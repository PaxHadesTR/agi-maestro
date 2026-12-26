"""Optional remote embedding providers (ADR 0021).

ADR 0016 §4 gave finding matching two methods and refused every remote provider. ADR 0021 amends it: the owner may
add a provider of their own choice, reached with an API key, and the program then sends a finding's text — redacted —
to it. This module owns that provider and everything around it:

- **One adapter, OpenAI-compatible.** :class:`RemoteEmbeddingProvider` is the ``/embeddings`` request of the OpenAI
  API: ``POST <base>/embeddings`` with ``{"model", "input": [...]}`` and ``Authorization: Bearer <key>``. The presets
  of :data:`PRESETS` fill the address and the model; a custom address is any ``https://`` one, or ``http://`` to a
  loopback address only (``127.0.0.0/8``, ``::1``, ``localhost``), so a plain-text key never crosses a network.
- **The record.** :class:`RemoteRecord` is the provider's name, preset, address, model and daily request limit. It is
  stored in ``[embeddings.remote]`` of ``config.toml`` through :mod:`agi_maestro.config_edit` — the writer the
  Critical settings path uses, with its read-back check — and it never holds the key.
- **The key.** One file per provider under the data directory (``paths.embeddings_key_path``), readable by the owner
  only, written the way the webhook's secret is written (``O_EXCL``, ``0o600``, ``osplatform.restrict_to_user``). It
  is never shown, logged, put in a card, an event, a decision record or a report.
- **What leaves the machine.** The text is :func:`agi_maestro.similarity.finding_text` (already ``redact_text``)
  passed through :func:`agi_maestro.redaction.redact_for_publish`, so the repository path, the machine's absolute
  paths and the owner's user name are masked too. :func:`outbound_text` is the one function every path that sends a
  finding's text uses — the live merge, the learning pass, the re-embed and the estimates — and
  :func:`agi_maestro.similarity.space_text` is the one decision of which text a provider is given, so the text a
  provider embeds is the text the cache key was built for. A project whose ``embeddings_remote`` is ``never`` sends
  nothing.
- **Models do not mix.** The cache stays keyed by ``(provider, model, text_hash)``, and a provider or model change
  re-embeds the stored findings of the open and recently decided runs as the ``embeddings_reembed`` Engine job. The
  one exception is measured, never assumed: when the remote model's family is the local pinned model's family
  (``bge-m3``), :func:`measure_interchangeability` embeds :data:`CALIBRATION_TEXTS` with both and the two are
  interchangeable only when every pair's cosine is at least :data:`INTERCHANGEABLE_MIN_COSINE`.
- **Limits and failures.** A provider has a daily request limit, counted in ``embedding_remote_usage`` and reported
  by :mod:`agi_maestro.usage`. When the limit is reached or the provider fails, matching uses the interchangeable
  local provider if there is one and the deterministic method otherwise, the run's report says so and
  :mod:`agi_maestro.alerts` names the cause. A remote failure never fails an audit.
"""

from __future__ import annotations

import ipaddress
import json
import math
import os
import re
import time
import urllib.error
import urllib.parse
import urllib.request
import uuid
from collections.abc import Callable, Mapping, Sequence
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agi_maestro import osplatform, paths, redaction, similarity

# --- the presets (ADR 0021 §2) ---------------------------------------------------------------------------------------

PRESET_CLOUDFLARE = "cloudflare"
PRESET_OPENAI = "openai"
PRESET_GEMINI = "gemini"
PRESET_MISTRAL = "mistral"
PRESET_CUSTOM = "custom"
PRESETS: tuple[str, ...] = (PRESET_CLOUDFLARE, PRESET_OPENAI, PRESET_GEMINI, PRESET_MISTRAL, PRESET_CUSTOM)

# The account id a Cloudflare address carries: the preset's address is a template, and the account is part of it.
ACCOUNT_PLACEHOLDER = "<account>"


@dataclass(frozen=True)
class Preset:
    """One preset of the ADR's table: the address it fills, the model it names and its daily request limit.

    ``daily_limit`` is the preset's own default, and it is an estimate of what the plan allows: Cloudflare's is set
    within the free plan's daily neurons for ``@cf/baai/bge-m3``, and the others are a conservative request count the
    owner may raise or lower. The limit is a setting, never a hard-coded ceiling.
    """

    name: str
    label: str
    base_url: str
    model: str
    daily_limit: int
    needs_account: bool = False
    cost_note: str = ""


PRESET_TABLE: Mapping[str, Preset] = {
    PRESET_CLOUDFLARE: Preset(
        PRESET_CLOUDFLARE,
        "Cloudflare Workers AI",
        f"https://api.cloudflare.com/client/v4/accounts/{ACCOUNT_PLACEHOLDER}/ai/v1",
        "@cf/baai/bge-m3",
        1000,
        needs_account=True,
        cost_note="billed in the account's daily neurons; 1000 requests is the free plan's estimate for bge-m3",
    ),
    PRESET_OPENAI: Preset(
        PRESET_OPENAI,
        "OpenAI",
        "https://api.openai.com/v1",
        "text-embedding-3-small",
        2000,
        cost_note="billed per token; text-embedding-3-small is the cheapest of the line",
    ),
    PRESET_GEMINI: Preset(
        PRESET_GEMINI,
        "Google Gemini",
        "https://generativelanguage.googleapis.com/v1beta/openai",
        "gemini-embedding-001",
        1000,
        cost_note="billed per token, with a free tier of requests per day",
    ),
    PRESET_MISTRAL: Preset(
        PRESET_MISTRAL,
        "Mistral",
        "https://api.mistral.ai/v1",
        "mistral-embed",
        1000,
        cost_note="billed per token",
    ),
    PRESET_CUSTOM: Preset(
        PRESET_CUSTOM,
        "Custom",
        "",
        "",
        1000,
        cost_note="the provider's own price; the program counts requests, never money",
    ),
}

# The bounds of a provider's name: a safe id, so it is a file name and a cache-key part without escaping.
NAME_PATTERN = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")
# The bounds of the daily limit: one request a day at least, and never more than a day has seconds.
MIN_DAILY_LIMIT = 1
MAX_DAILY_LIMIT = 1_000_000

# The request: the batch size one call carries, the timeout, and the two probe texts the preview embeds.
EMBED_BATCH_SIZE = 32
REMOTE_TIMEOUT_SECONDS = 60.0
PROBE_TEXTS: tuple[str, ...] = (
    "Unbounded integer operation | BUG-LOGIC | service.py\nvalue = int(request.args['n'])",
    "Missing request timeout | BUG-RELIABILITY | client.py\nresponse = session.get(url)",
)

# The calibration set of ADR 0021 §4: twenty fixed texts, embedded with both providers when their model families
# match. They are the shape of a finding's text (a title, a check, a file and a snippet), so the measurement is made
# on what matching really sends.
CALIBRATION_TEXTS: tuple[str, ...] = (
    "Unbounded integer operation | BUG-LOGIC | service.py\nvalue = int(request.args['n'])",
    "Missing request timeout | BUG-RELIABILITY | client.py\nresponse = session.get(url)",
    "SQL built by string concatenation | SEC-SQLI | db.py\nquery = 'SELECT * FROM t WHERE id=' + user_id",
    "Path traversal in the download handler | SEC-PATH | files.py\nopen(os.path.join(root, name))",
    "Secret committed in the settings file | SEC-SECRETS | config.py\nAPI_KEY = 'sk-live-...'",
    "Weak hash for a password | SEC-CRYPTO | auth.py\nhashlib.md5(password.encode()).hexdigest()",
    "Unvalidated redirect target | SEC-REDIRECT | views.py\nreturn redirect(request.args['next'])",
    "Command built from user input | SEC-CMD | runner.py\nsubprocess.run('ls ' + path, shell=True)",
    "Broad exception hides a failure | BUG-ERRORS | worker.py\nexcept Exception:\n    pass",
    "Mutable default argument | BUG-PY | helpers.py\ndef add(item, items=[]):",
    "Resource opened without a context manager | BUG-RESOURCE | io.py\nhandle = open(path)",
    "Race between check and use | BUG-RACE | cache.py\nif key not in cache:\n    cache[key] = load(key)",
    "Unbounded retry loop | BUG-RETRY | net.py\nwhile True:\n    try:\n        return call()",
    "Missing authorization check | SEC-AUTHZ | api.py\nreturn get_record(record_id)",
    "Debug flag left on | BUG-CONFIG | app.py\napp.run(debug=True)",
    "Integer overflow in the total | BUG-NUM | stats.py\ntotal = count * size",
    "Unescaped template output | SEC-XSS | page.html\n<div>{{ user_input }}</div>",
    "Insecure deserialization | SEC-DESER | jobs.py\npickle.loads(payload)",
    "Missing rate limit on sign-in | SEC-RATE | login.py\nreturn authenticate(user, password)",
    "Log line carries a credential | SEC-LOG | http.py\nlogger.info('token=%s', token)",
)
# The cosine every calibration pair must reach for the two providers to be interchangeable (ADR 0021 §4).
INTERCHANGEABLE_MIN_COSINE = 0.99

# The reason a provider is not used, as the report and the alert show it.
LIMIT_REACHED_REASON = "the remote provider's daily request limit is reached"
NOT_CONFIGURED_REASON = "no remote embedding provider is configured"
KEY_MISSING_REASON = "the remote embedding provider's key file is missing"

# The table of ``config.toml`` the record lives in, and its keys.
CONFIG_SECTION = "embeddings"
CONFIG_TABLE = "remote"
RECORD_KEYS: tuple[str, ...] = ("name", "preset", "base_url", "model", "daily_limit")

# The usage table's day column is a UTC calendar day, the clock every stored timestamp uses.
DAY_FORMAT = "%Y-%m-%d"

# The runs whose findings a provider change re-embeds (ADR 0021 §4): the open ones, and the ones decided within this
# many days. An older run's vectors are only read when its report is opened again, and the cache fills then.
OPEN_RUN_STATUSES: tuple[str, ...] = (
    "PREFLIGHT",
    "PRIMARY_AUDIT_RUNNING",
    "DISPATCHED",
    "ANALYZING",
    "VERIFICATION_PENDING",
    "VERIFICATION_DISPATCHING",
    "VERIFICATION_RUNNING",
    "EVIDENCE_VALIDATION",
    "READY_FOR_REVIEW",
    "PENDING_APPROVAL",
)
REEMBED_RECENT_DAYS = 30
# The one value of ``projects.embeddings_remote`` that lets a finding's text leave the machine (ADR 0021 §3). The
# switch fails closed: any other stored value — ``never``, a typo, an empty column — sends nothing, so the SQL that
# counts and re-embeds a project's findings asks for exactly this value and never for "not never".
REMOTE_ALLOWED = "allowed"
_REMOTE_ALLOWED_SQL = (
    f"(p.project_key IS NULL OR LOWER(TRIM(COALESCE(p.embeddings_remote, ''))) = '{REMOTE_ALLOWED}')"
)
# What one audit's matching sends when the database has no run to count: an estimate, and it says so.
DEFAULT_AUDIT_TEXTS = 40
DEFAULT_TEXT_CHARS = 240
# A rough token count for the cost estimate: four characters a token, which is what the providers' own guides use.
CHARS_PER_TOKEN = 4

HttpFn = Callable[[str, dict[str, Any], Mapping[str, str], float], tuple[int, Any, str]]


class RemoteEmbeddingError(ValueError):
    """A provider the program refuses: the message says why, and nothing is written."""


# --- the record (ADR 0021 §2) ----------------------------------------------------------------------------------------

@dataclass(frozen=True)
class RemoteRecord:
    """One configured provider: its name, its preset, its address, its model and its daily request limit.

    The key is not here: it lives in its own file (:func:`key_path`), and :meth:`document` is what every answer, log,
    event and report may carry.
    """

    name: str
    preset: str
    base_url: str
    model: str
    daily_limit: int

    @property
    def provider_name(self) -> str:
        """The cache key's provider part and the name a report shows: ``remote:<name>``."""
        return f"{similarity.PROVIDER_REMOTE}:{self.name}"

    @property
    def host(self) -> str:
        """The address's host, which is what a confirmation names instead of the whole address."""
        try:
            return str(urllib.parse.urlparse(self.base_url).hostname or "")
        except ValueError:
            return ""

    def document(self) -> dict[str, Any]:
        """The record as an answer carries it: every field, and never a key."""
        return {
            "name": self.name,
            "preset": self.preset,
            "base_url": self.base_url,
            "model": self.model,
            "daily_limit": int(self.daily_limit),
            "provider": self.provider_name,
            "host": self.host,
        }


def validate_name(value: Any) -> str:
    """A provider's name: a safe id of 1-32 characters, lower-cased, or a :class:`RemoteEmbeddingError`."""
    name = str(value or "").strip().lower()
    if not NAME_PATTERN.match(name):
        raise RemoteEmbeddingError(
            "the provider's name must be 1-32 characters of a-z, 0-9, '_' or '-', starting with a letter or a digit."
        )
    return name


def _is_loopback(host: str) -> bool:
    """Whether a host is loopback, which is the only place a plain ``http://`` may go.

    A name is resolved by nothing here: ``localhost`` is loopback, and every other name is not, because resolving it
    would be a network call and a name that resolves to a loopback address today may not tomorrow. A link-local
    address (``169.254.0.0/16``, ``fe80::/10``), the unspecified address (``0.0.0.0``, ``::``) and a private RFC 1918
    one are not loopback: a plain-text key never crosses a network, not even the owner's own.
    """
    text = str(host or "").strip().strip("[]").lower()
    if not text:
        return False
    if text == "localhost" or text.endswith(".localhost"):
        return True
    try:
        address = ipaddress.ip_address(text)
    except ValueError:
        return False
    return bool(address.is_loopback)


def validate_address(value: Any) -> str:
    """A provider's base address: ``https://`` any host, ``http://`` loopback only (ADR 0021 §2).

    The address is normalized (no trailing ``/``, no query, no fragment, no userinfo) and refused when it carries a
    credential in its userinfo: the key is the only credential this program sends, and it never travels in a URL. A
    control character, a whitespace, a port outside 1-65535 and a port that is not a number are refused too, so the
    address a request is built from is the address that was validated.
    """
    text = str(value or "").strip()
    if not text:
        raise RemoteEmbeddingError("the provider's address is required.")
    if any(character.isspace() or ord(character) < 32 or ord(character) == 127 for character in text):
        raise RemoteEmbeddingError(
            "the provider's address must not carry a whitespace or a control character."
        )
    try:
        parsed = urllib.parse.urlparse(text)
    except ValueError as exc:
        raise RemoteEmbeddingError(f"the provider's address is not a URL: {exc}") from None
    scheme = (parsed.scheme or "").lower()
    if scheme not in ("https", "http"):
        raise RemoteEmbeddingError("the provider's address must start with https:// (or http:// on this machine).")
    if parsed.username or parsed.password:
        raise RemoteEmbeddingError("the provider's address must not carry a user name or a password.")
    if parsed.query or parsed.fragment:
        raise RemoteEmbeddingError("the provider's address must not carry a query or a fragment.")
    try:
        port = parsed.port
    except ValueError as exc:
        raise RemoteEmbeddingError(f"the provider's address carries an invalid port: {exc}") from None
    if port is not None and not 1 <= int(port) <= 65535:
        raise RemoteEmbeddingError("the provider's address carries a port outside 1-65535.")
    host = parsed.hostname or ""
    if not host:
        raise RemoteEmbeddingError("the provider's address names no host.")
    if scheme == "http" and not _is_loopback(host):
        raise RemoteEmbeddingError(
            "a plain http:// address is allowed only on loopback (127.0.0.0/8, ::1, localhost); use https:// for "
            f"{host!r}."
        )
    path = parsed.path.rstrip("/")
    netloc = parsed.netloc
    return f"{scheme}://{netloc}{path}"


def preset_address(preset: str, account: str = "") -> str:
    """The address a preset fills, with the account id a Cloudflare address carries (ADR 0021 §2)."""
    entry = PRESET_TABLE.get(str(preset or "").strip().lower())
    if entry is None:
        raise RemoteEmbeddingError(f"unknown preset {preset!r}; the presets are {', '.join(PRESETS)}.")
    if not entry.needs_account:
        return entry.base_url
    chosen = str(account or "").strip()
    if not chosen:
        raise RemoteEmbeddingError("the Cloudflare preset needs the account id its address carries.")
    if not re.match(r"^[A-Za-z0-9_-]{1,64}$", chosen):
        raise RemoteEmbeddingError("the Cloudflare account id must be 1-64 characters of a-z, A-Z, 0-9, '_' or '-'.")
    return entry.base_url.replace(ACCOUNT_PLACEHOLDER, chosen)


def build_record(
    *,
    name: Any,
    preset: Any,
    model: Any = None,
    base_url: Any = None,
    account: Any = None,
    daily_limit: Any = None,
) -> RemoteRecord:
    """The record a payload names, validated: the preset fills what it does not name (ADR 0021 §2).

    A preset fills the address and the model; ``custom`` needs both. The daily limit defaults to the preset's own and
    is bounded. Nothing is written here.
    """
    chosen_preset = str(preset or "").strip().lower()
    entry = PRESET_TABLE.get(chosen_preset)
    if entry is None:
        raise RemoteEmbeddingError(f"unknown preset {preset!r}; the presets are {', '.join(PRESETS)}.")
    address = str(base_url or "").strip() or preset_address(chosen_preset, str(account or ""))
    chosen_model = str(model or "").strip() or entry.model
    if not chosen_model:
        raise RemoteEmbeddingError("the provider's model is required.")
    if len(chosen_model) > 200 or any(ord(character) < 32 for character in chosen_model):
        raise RemoteEmbeddingError("the provider's model must be at most 200 characters, without control characters.")
    limit = entry.daily_limit if daily_limit is None else daily_limit
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise RemoteEmbeddingError("the daily limit must be a whole number of requests.")
    if not MIN_DAILY_LIMIT <= int(limit) <= MAX_DAILY_LIMIT:
        raise RemoteEmbeddingError(
            f"the daily limit must be between {MIN_DAILY_LIMIT} and {MAX_DAILY_LIMIT} requests."
        )
    return RemoteRecord(
        name=validate_name(name),
        preset=chosen_preset,
        base_url=validate_address(address),
        model=chosen_model,
        daily_limit=int(limit),
    )


def _record_from_table(node: Any) -> RemoteRecord | None:
    """The record a ``[embeddings.remote]`` table holds, or ``None`` when it holds none.

    A table that names no provider is ``None``; a table that names one and carries a value the program refuses is a
    :class:`RemoteEmbeddingError`, so :func:`read_record` reads it as "no provider" and :func:`validate_table` refuses
    to write it. Nothing is coerced: an empty model, an unknown preset, a boolean or a negative limit and a limit
    written as text are all refused, never replaced by a default.
    """
    if not isinstance(node, Mapping):
        return None
    name = str(node.get("name") or "").strip().lower()
    if not name:
        return None
    preset = str(node.get("preset") or "").strip().lower()
    if preset not in PRESET_TABLE:
        raise RemoteEmbeddingError(
            f"[{CONFIG_SECTION}.{CONFIG_TABLE}] names an unknown preset {preset!r}; the presets are "
            f"{', '.join(PRESETS)}."
        )
    model = node.get("model")
    if not isinstance(model, str) or not model.strip():
        raise RemoteEmbeddingError(f"[{CONFIG_SECTION}.{CONFIG_TABLE}] must name the provider's model.")
    model = model.strip()
    if len(model) > 200 or any(ord(character) < 32 for character in model):
        raise RemoteEmbeddingError(
            f"[{CONFIG_SECTION}.{CONFIG_TABLE}] model must be at most 200 characters, without control characters."
        )
    limit = node.get("daily_limit")
    if isinstance(limit, bool) or not isinstance(limit, int):
        raise RemoteEmbeddingError(
            f"[{CONFIG_SECTION}.{CONFIG_TABLE}] daily_limit must be a whole number of requests."
        )
    if not MIN_DAILY_LIMIT <= int(limit) <= MAX_DAILY_LIMIT:
        raise RemoteEmbeddingError(
            f"[{CONFIG_SECTION}.{CONFIG_TABLE}] daily_limit must be between {MIN_DAILY_LIMIT} and "
            f"{MAX_DAILY_LIMIT} requests."
        )
    return RemoteRecord(
        name=validate_name(name),
        preset=preset,
        base_url=validate_address(node.get("base_url")),
        model=model,
        daily_limit=int(limit),
    )


def read_record(config: Mapping[str, Any] | None = None) -> RemoteRecord | None:
    """The configured provider, or ``None`` when none is configured (or the record cannot be read).

    ``config`` is the parsed ``config.toml``; without it the program's own file is read. A record the program cannot
    read is ``None``: a typo never turns a provider on, and a ``config.toml`` that cannot be parsed at all is no
    provider either, never a crash in the middle of an audit's finalization.
    """
    try:
        loaded = paths.load_config() if config is None else config
    except paths.ConfigError:
        return None
    if not isinstance(loaded, Mapping):
        return None
    node = loaded.get(CONFIG_SECTION)
    if not isinstance(node, Mapping):
        return None
    try:
        return _record_from_table(node.get(CONFIG_TABLE))
    except RemoteEmbeddingError:
        return None


def validate_table(config: Mapping[str, Any]) -> RemoteRecord | None:
    """The program's own loader for ``[embeddings.remote]``: the record it holds, or ``None`` when it holds none.

    It is what :func:`agi_maestro.config_edit.set_table` runs on the new text before it replaces ``config.toml``, so a
    record the program would refuse is never written. A table that is present but unreadable is a ``ValueError``.
    """
    if not isinstance(config, Mapping):
        return None
    node = config.get(CONFIG_SECTION)
    if not isinstance(node, Mapping):
        return None
    table = node.get(CONFIG_TABLE)
    if table is None:
        return None
    if not isinstance(table, Mapping):
        raise RemoteEmbeddingError(f"[{CONFIG_SECTION}.{CONFIG_TABLE}] must be a table.")
    record = _record_from_table(table)
    if record is None:
        raise RemoteEmbeddingError(
            f"[{CONFIG_SECTION}.{CONFIG_TABLE}] must name a provider: name, preset, base_url, model and daily_limit."
        )
    return record


def write_record(record: RemoteRecord, *, path: Path | None = None) -> Path:
    """Store the record in ``[embeddings.remote]`` of ``config.toml``, and never the key (ADR 0021 §2).

    The write goes through :func:`agi_maestro.config_edit.set_sub_table` — the writer the Critical settings path uses
    — so every other line and comment of the file survives, the new text is read back with the program's own loader
    and the file is replaced atomically. Only the ``[embeddings.remote]`` header's own lines change: a sibling key or
    table under ``[embeddings]`` is left exactly as it was.
    """
    from agi_maestro import config_edit

    table = {
        "name": record.name,
        "preset": record.preset,
        "base_url": record.base_url,
        "model": record.model,
        "daily_limit": int(record.daily_limit),
    }
    return config_edit.set_sub_table(
        CONFIG_SECTION, CONFIG_TABLE, table, path=path, validate=validate_table
    )


def remove_record(*, path: Path | None = None) -> bool:
    """Remove ``[embeddings.remote]`` from ``config.toml``; ``True`` when there was one to remove.

    Only that one subtable goes: a sibling key or table under ``[embeddings]`` is left exactly as it was, and so is
    every other line and comment of the file.
    """
    from agi_maestro import config_edit

    target = Path(path) if path is not None else paths.config_path()
    if read_record(paths.load_config(target)) is None:
        return False
    config_edit.remove_table(CONFIG_SECTION, CONFIG_TABLE, path=target, validate=validate_table)
    return True


# --- the key file (ADR 0021 §2) --------------------------------------------------------------------------------------

def key_path(home: Path | str, name: str) -> Path:
    """One provider's key file: ``<home>/secrets/embeddings-<name>.key`` (``paths.embeddings_key_path``)."""
    return paths.embeddings_key_path(Path(home), validate_name(name))


def write_key(home: Path | str, name: str, key: str) -> dict[str, Any]:
    """Write one provider's key, readable by the owner only, and answer its path and whether it was restricted.

    The file is created with ``O_EXCL`` and ``0o600`` and restricted with ``osplatform.restrict_to_user`` before the
    key is written, exactly as the webhook's secret is (ADR 0019 §2.4): the key never sits in a file another account
    can read, not even for the moment between the write and the chmod. An empty key is refused, and so is a key that
    carries a newline (the file is one line).
    """
    text = str(key or "").strip()
    if not text:
        raise RemoteEmbeddingError("the provider's key is required.")
    if any(character in text for character in "\r\n"):
        raise RemoteEmbeddingError("the provider's key must be one line.")
    if len(text) > 4096:
        raise RemoteEmbeddingError("the provider's key is longer than 4096 characters.")
    destination = key_path(home, name)
    destination.parent.mkdir(parents=True, exist_ok=True)
    tmp = destination.with_name(f"{destination.name}.{uuid.uuid4().hex}.tmp")
    fd = os.open(str(tmp), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            restricted = osplatform.restrict_to_user(tmp)
            handle.write(text + "\n")
        os.replace(tmp, destination)
    except BaseException:
        try:
            tmp.unlink()
        except OSError:
            pass
        raise
    return {"path": str(destination), "restricted": bool(restricted)}


def read_key(home: Path | str, name: str) -> str | None:
    """One provider's key, or ``None`` when its file is missing or unreadable. The value is never logged."""
    try:
        raw = key_path(home, name).read_text(encoding="utf-8")
    except (FileNotFoundError, OSError, RemoteEmbeddingError):
        return None
    text = raw.strip()
    return text or None


def key_present(home: Path | str, name: str) -> bool:
    """Whether one provider's key file exists and holds a key."""
    return read_key(home, name) is not None


def remove_key(home: Path | str, name: str) -> bool:
    """Delete one provider's key file; ``True`` when there was one."""
    try:
        key_path(home, name).unlink()
        return True
    except (FileNotFoundError, OSError, RemoteEmbeddingError):
        return False


# --- the request -----------------------------------------------------------------------------------------------------

class _NoRedirect(urllib.request.HTTPRedirectHandler):
    """A redirect is never followed: the answer is the 3xx itself (the webhook's own rule, ADR 0015 §6).

    Python's default handler follows a 3xx and forwards the request's headers — ``Authorization: Bearer <key>``
    included — to the new address, across hosts and across an ``https://`` to ``http://`` downgrade. A provider that
    answers a redirect is a provider that did not embed the texts, and the key never travels to an address the owner
    did not configure.
    """

    def redirect_request(self, req: Any, fp: Any, code: int, msg: str, headers: Any, newurl: str) -> None:
        return None


def scrub_key(text: Any, key: str) -> str:
    """The text with the provider's literal key replaced, then every other secret redacted.

    :func:`agi_maestro.redaction.redact_text` knows the prefixes of the well-known providers; a Cloudflare, Mistral or
    custom key has none, so a provider that echoes the key in an error body would leak it into the usage row, the
    probe's answer, the alert and the log. The literal key is replaced first, whatever its shape.
    """
    value = str(text or "")
    secret = str(key or "")
    if secret:
        value = value.replace(secret, redaction.REDACTED)
    return redaction.redact_text(value)


def default_http(
    url: str, body: dict[str, Any], headers: Mapping[str, str], timeout: float
) -> tuple[int, Any, str]:
    """One JSON POST, with a transport failure turned into status 0 and its reason (never a crash).

    No proxy is used: the address is the owner's own, and a proxy would see the key. No redirect is followed, so the
    key never travels to an address the owner did not configure. The error body is redacted before it is returned, so
    a provider that echoes the request in its error cannot leak the key into a log.
    """
    data = json.dumps(body).encode("utf-8")
    sent = {"Content-Type": "application/json", "Accept": "application/json", **dict(headers)}
    request = urllib.request.Request(url, data=data, headers=sent, method="POST")
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}), _NoRedirect())
        with opener.open(request, timeout=timeout) as response:
            raw = response.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw) if raw.strip() else None
            return int(response.status), parsed, ""
    except urllib.error.HTTPError as exc:
        raw = ""
        try:
            raw = exc.read().decode("utf-8", errors="replace")
        except Exception:  # noqa: BLE001 - an unreadable error body is an empty one
            raw = ""
        parsed = None
        if raw.strip():
            try:
                parsed = json.loads(raw)
            except ValueError:
                parsed = None
        return int(exc.code), parsed, redaction.redact_text(raw or str(exc))
    except Exception as exc:  # noqa: BLE001 - a transport failure is a status 0, never a crash
        return 0, None, redaction.sanitize_exception(exc)


def _finite_vector(values: Any) -> list[float] | None:
    """One vector as a list of finite floats, or ``None`` when it is not one (a NaN is never a coordinate)."""
    if not isinstance(values, (list, tuple)) or not values:
        return None
    vector: list[float] = []
    for value in values:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None
        try:
            number = float(value)
        except (OverflowError, ValueError):
            return None
        if not math.isfinite(number):
            return None
        vector.append(number)
    return vector


class RemoteEmbeddingProvider(similarity.SimilarityProvider):
    """One configured provider: the OpenAI-compatible ``/embeddings`` request, cached, compared by cosine.

    ``name`` is ``remote:<name>`` and ``model`` the provider's model, so the cache key is the provider's own and a
    model change never reads a vector the old one wrote. ``embed`` sends the texts in batches of
    :data:`EMBED_BATCH_SIZE`; a batch the provider refuses yields an empty vector per text and records the reason in
    ``last_error``, so a merge pass degrades instead of aborting the finalization. Every request is counted in
    ``embedding_remote_usage`` when the provider has a connection, and the daily limit is checked before each batch.
    """

    uses_cache = True
    threshold = similarity.MERGE_THRESHOLD_LOCAL
    # The text this provider is sent is the outbound text (``outbound_text``), never the local one: the merge, the
    # learning pass and the re-embed build the text they embed from this flag (``similarity.space_text``), so the
    # text a provider embeds is the text the cache key was built for.
    outbound = True

    def __init__(
        self,
        record: RemoteRecord,
        key: str,
        *,
        conn: Any | None = None,
        http: HttpFn | None = None,
        batch_size: int = EMBED_BATCH_SIZE,
        timeout: float = REMOTE_TIMEOUT_SECONDS,
        count: bool = True,
    ) -> None:
        self.record = record
        self.name = record.provider_name
        self.model = record.model
        self._key = str(key or "")
        self._conn = conn
        self._http = http
        self._batch_size = max(1, int(batch_size))
        self._timeout = float(timeout)
        self._count = bool(count) and conn is not None
        self._failure_noted = False
        self.last_error = ""
        self.last_status = 0
        self.requests = 0
        self.latency_ms = 0.0

    # -- the limit --

    def limit_reached(self) -> bool:
        """Whether this provider's daily request limit is reached (ADR 0021 §5).

        Every request is counted in the usage table as it is made, so the table is the one source of truth: a provider
        that has already spent its day's requests is not asked again, and a caller that selects it falls back before
        it sends anything.
        """
        if self._conn is None:
            return False
        return requests_today(self._conn, self.record.name) >= int(self.record.daily_limit)

    def _count_request(self, count: int) -> None:
        """Count requests in the usage table, when this provider has a connection to count them in."""
        if not self._count:
            return
        try:
            record_requests(self._conn, self.record.name, count)
        except Exception:  # noqa: BLE001 - a counter that cannot be written never fails an audit
            pass

    def _count_failure(self, reason: str) -> None:
        """Record a failure, so the alert names it (ADR 0021 §5)."""
        if not self._count:
            return
        try:
            record_failure(self._conn, self.record.name, reason)
        except Exception:  # noqa: BLE001 - a counter that cannot be written never fails an audit
            pass

    def note_failure(self, reason: str) -> None:
        """Record why this provider is not serving, at most once per run and once per day (ADR 0021 §5).

        ``status``, ``embeddings show`` and the GUI's choice document build the provider on every read, and a read
        must never write: the reason is recorded when matching really embeds something, and a reason today's row
        already carries is not recorded again, so the alert's count is the number of attempts and not the number of
        reads.
        """
        if self._failure_noted or not self._count:
            return
        self._failure_noted = True
        try:
            if failure_recorded_today(self._conn, self.record.name, reason):
                return
            record_failure(self._conn, self.record.name, reason)
        except Exception:  # noqa: BLE001 - a counter that cannot be written never fails an audit
            pass

    # -- the request --

    def _call(self, body: dict[str, Any]) -> tuple[int, Any, str]:
        """One HTTP call through the injected transport, with a transport failure turned into status 0."""
        headers = {"Authorization": f"Bearer {self._key}"}
        try:
            call = self._http if self._http is not None else default_http
            return call(f"{self.record.base_url}/embeddings", body, headers, self._timeout)
        except Exception as exc:  # noqa: BLE001 - a transport failure is a status 0, never a crash
            return 0, None, scrub_key(redaction.sanitize_exception(exc), self._key)

    def _embed_batch(self, texts: Sequence[str]) -> list[list[float]]:
        """One ``/embeddings`` call: one vector per text, or an empty vector each when the call fails."""
        if self.limit_reached():
            self.last_error = LIMIT_REACHED_REASON
            return [[] for _ in texts]
        started = time.monotonic()
        status, data, err = self._call({"model": self.record.model, "input": list(texts)})
        self.latency_ms = (time.monotonic() - started) * 1000.0
        self.last_status = int(status)
        self.requests += 1
        self._count_request(1)
        if status != 200 or not isinstance(data, dict):
            self.last_error = scrub_key(
                f"the provider did not embed the texts: {err or f'HTTP {status}'}", self._key
            )
            self._count_failure(self.last_error)
            return [[] for _ in texts]
        raw = data.get("data")
        if not isinstance(raw, list) or len(raw) != len(texts):
            self.last_error = "the provider answered with a different number of embeddings than texts"
            self._count_failure(self.last_error)
            return [[] for _ in texts]
        vectors: list[list[float]] = []
        dimensions = 0
        for item in raw:
            values = item.get("embedding") if isinstance(item, Mapping) else item
            vector = _finite_vector(values)
            if vector is None:
                self.last_error = "the provider answered with an embedding that is not a list of finite numbers"
                self._count_failure(self.last_error)
                return [[] for _ in texts]
            if dimensions and len(vector) != dimensions:
                self.last_error = "the provider answered with embeddings of different dimensions"
                self._count_failure(self.last_error)
                return [[] for _ in texts]
            dimensions = len(vector)
            vectors.append(vector)
        return vectors

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        """One vector per text, in the order the texts were given, in batches of :data:`EMBED_BATCH_SIZE`."""
        vectors: list[list[float]] = []
        for start in range(0, len(texts), self._batch_size):
            vectors.extend(self._embed_batch(texts[start:start + self._batch_size]))
        return vectors

    def similarity(self, left: str, right: str) -> float:
        """The cosine of the two texts' vectors, 0.0 when either could not be embedded."""
        vectors = self.embed([left, right])
        if len(vectors) != 2:
            return 0.0
        return similarity.cosine_similarity(vectors[0], vectors[1])


class RemoteWithFallback(similarity.SimilarityProvider):
    """The remote provider, with the backup ADR 0021 §5 names: the interchangeable local one, else deterministic.

    ``name`` and ``model`` stay the remote provider's, so the cache key is the remote's while it serves. When it
    fails, the wrapper switches to ``fallback`` for the rest of its life and records why in ``fallback_reason``; the
    report and the alert read that. ``uses_cache``, ``threshold``, ``serving`` and ``outbound`` follow the provider
    that serves, so the whole call is made in one space: the interchangeable local provider shares the cache key
    family (ADR 0021 §4) and its cosine threshold, and the deterministic one does not, so nothing is stored under the
    remote's key once it has taken over and the merge compares its Jaccard scores against its own threshold. The text
    the provider is given follows the same rule: only a provider that really sends it off the machine is given the
    outbound text, so the fallback embeds the local text its own space was measured with.
    """

    def __init__(
        self,
        remote: RemoteEmbeddingProvider,
        fallback: similarity.SimilarityProvider,
        *,
        reason: str = "",
    ) -> None:
        self.remote = remote
        self.fallback = fallback
        self.name = remote.name
        self.model = remote.model
        self.last_error = ""
        self.fallback_reason = str(reason or "")
        self._served_by: similarity.SimilarityProvider = remote if not reason else fallback

    @property
    def outbound(self) -> bool:  # type: ignore[override]
        """Whether the provider that serves now sends its text off the machine: the remote's answer, else the fallback's."""
        return bool(getattr(self._served_by, "outbound", False))

    @property
    def uses_cache(self) -> bool:  # type: ignore[override]
        """Whether the provider that serves stores its vectors: the remote and the local one do, deterministic not."""
        return bool(getattr(self._served_by, "uses_cache", False))

    @property
    def threshold(self) -> float:  # type: ignore[override]
        """The similarity at or above which two findings merge, in the space that serves now."""
        try:
            return float(getattr(self._served_by, "threshold", similarity.MERGE_THRESHOLD))
        except (TypeError, ValueError):
            return similarity.MERGE_THRESHOLD

    @property
    def serving(self) -> str:
        """The name of the provider that serves now: the remote's, the local one's or ``deterministic``."""
        return str(getattr(self._served_by, "name", ""))

    @property
    def serving_model(self) -> str:
        """The model of the provider that serves now, which is what the report names next to ``serving``."""
        return str(getattr(self._served_by, "model", ""))

    @property
    def cache_partners(self) -> tuple[similarity.SimilarityProvider, ...]:
        """The providers whose cached vectors this one may read: the interchangeable local one, and the remote.

        The two are interchangeable only when the measurement said so (ADR 0021 §4), and then a vector either wrote
        is the other's: the cache lookup reads the partner's key before it asks the provider, so a provider change
        between two interchangeable models re-embeds nothing.
        """
        partners: list[similarity.SimilarityProvider] = []
        for candidate in (self.remote, self.fallback):
            if candidate is self._served_by:
                continue
            if not bool(getattr(candidate, "uses_cache", False)):
                continue
            if str(getattr(candidate, "name", "")) == similarity.PROVIDER_DETERMINISTIC:
                continue
            partners.append(candidate)
        return tuple(partners)

    def _switch(self, reason: str) -> None:
        """Fall back for the rest of this provider's life, and keep the reason the report shows."""
        self.fallback_reason = reason
        self._served_by = self.fallback

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        """The remote provider's vectors, or the fallback's once it has failed — never a mix of the two."""
        if self._served_by is not self.remote:
            return self._served_by.embed(texts)
        vectors = self.remote.embed(texts)
        if self.remote.last_error:
            self.last_error = self.remote.last_error
            self._switch(self.remote.last_error)
            # The whole call is made again with the provider that serves now: a vector of the remote's space and one
            # of the fallback's are never returned together.
            return self._served_by.embed(texts)
        return vectors

    def similarity(self, left: str, right: str) -> float:
        """The similarity of the two texts, in the space of whichever provider serves."""
        if self._served_by is not self.remote:
            return self._served_by.similarity(left, right)
        vectors = self.remote.embed([left, right])
        if self.remote.last_error:
            self.last_error = self.remote.last_error
            self._switch(self.remote.last_error)
            return self._served_by.similarity(left, right)
        if len(vectors) != 2:
            return 0.0
        return similarity.cosine_similarity(vectors[0], vectors[1])


# --- the usage counter (ADR 0021 §5) ---------------------------------------------------------------------------------

def _today() -> str:
    """The UTC calendar day the usage table counts under."""
    from datetime import datetime, timezone

    return datetime.now(timezone.utc).strftime(DAY_FORMAT)


def day_of(moment: Any = None) -> str:
    """The UTC calendar day of one instant, which is the key the usage table counts under.

    ``moment`` is an aware datetime or a stored timestamp; without it the real clock is read. A caller that already
    holds the document's clock passes it, so a test's fixed instant and the row it seeded agree.
    """
    from datetime import datetime, timezone

    if moment is None:
        return _today()
    if isinstance(moment, datetime):
        value = moment if moment.tzinfo is not None else moment.replace(tzinfo=timezone.utc)
        return value.astimezone(timezone.utc).strftime(DAY_FORMAT)
    text = str(moment).strip()
    return text[:10] if len(text) >= 10 else _today()


def requests_today(conn: Any, name: str) -> int:
    """The requests one provider has made today, or 0 when the table has no row (or cannot be read)."""
    try:
        row = conn.execute(
            "SELECT requests FROM embedding_remote_usage WHERE provider=? AND day=?",
            (str(name), _today()),
        ).fetchone()
    except Exception:  # noqa: BLE001 - a database migrated before the table existed counts nothing
        return 0
    if row is None:
        return 0
    try:
        return int(row["requests"] or 0)
    except (TypeError, ValueError):
        return 0


def record_requests(conn: Any, name: str, count: int = 1) -> None:
    """Count ``count`` requests of one provider today, in the usage table (ADR 0021 §5)."""
    conn.execute(
        """INSERT INTO embedding_remote_usage(provider, day, requests, updated_at)
           VALUES(?, ?, ?, datetime('now'))
           ON CONFLICT(provider, day) DO UPDATE SET
               requests=requests + excluded.requests,
               updated_at=excluded.updated_at""",
        (str(name), _today(), max(0, int(count))),
    )


def record_failure(conn: Any, name: str, reason: str) -> None:
    """Record one failure of a provider today, so the alert names its cause (ADR 0021 §5)."""
    conn.execute(
        """INSERT INTO embedding_remote_usage(provider, day, requests, failures, last_error, last_failure_at,
                                              updated_at)
           VALUES(?, ?, 0, 1, ?, datetime('now'), datetime('now'))
           ON CONFLICT(provider, day) DO UPDATE SET
               failures=failures + 1,
               last_error=excluded.last_error,
               last_failure_at=excluded.last_failure_at,
               updated_at=excluded.updated_at""",
        (str(name), _today(), redaction.redact_text(str(reason))[:500]),
    )


def failure_recorded_today(conn: Any, name: str, reason: str) -> bool:
    """Whether today's row already carries this failure reason, so a second attempt does not count twice.

    The alert reports "failed N time(s) today", so N must be the number of attempts that really failed and not the
    number of times a surface asked which provider serves: a reason already recorded today is not recorded again
    (ADR 0021 §5).
    """
    try:
        row = conn.execute(
            "SELECT last_error FROM embedding_remote_usage WHERE provider=? AND day=?",
            (str(name), _today()),
        ).fetchone()
    except Exception:  # noqa: BLE001 - a database migrated before the table existed has no failure
        return False
    if row is None:
        return False
    return str(row["last_error"] or "") == redaction.redact_text(str(reason))[:500]


def usage_document(
    conn: Any,
    record: RemoteRecord | None = None,
    *,
    moment: Any = None,
    start: Any = None,
    end: Any = None,
) -> list[dict[str, Any]]:
    """The remote providers' usage of one period, as ``agimaestro usage`` reports it (ADR 0021 §5).

    One entry per provider the table holds a row for in the period, plus the configured one when it has none yet, so
    the dashboard always names the provider the owner set up. ``moment`` is the dashboard's clock: without ``start``
    and ``end`` the period is the day it names, so a period other than today reports the day it asked for and never
    the real clock's. ``start`` and ``end`` are the dashboard's own period bounds (``usage._period_bounds``), so
    ``7d``, ``30d`` and ``month`` count every day of the period and not only its last one; ``day`` is the period's
    last day, which is the day the document is about.
    """
    first = day_of(start) if start is not None else day_of(moment)
    last = day_of(end) if end is not None else first
    if last < first:
        first, last = last, first
    rows: list[dict[str, Any]] = []
    try:
        found = conn.execute(
            "SELECT provider, SUM(requests) AS requests, SUM(failures) AS failures "
            "FROM embedding_remote_usage WHERE day BETWEEN ? AND ? GROUP BY provider ORDER BY provider",
            (first, last),
        ).fetchall()
        failures = conn.execute(
            "SELECT provider, last_error, last_failure_at FROM embedding_remote_usage "
            "WHERE day BETWEEN ? AND ? AND COALESCE(last_failure_at, '') <> '' "
            "ORDER BY day DESC, last_failure_at DESC",
            (first, last),
        ).fetchall()
    except Exception:  # noqa: BLE001 - a database migrated before the table existed has no usage
        found, failures = [], []
    latest: dict[str, Any] = {}
    for row in failures:
        latest.setdefault(str(row["provider"] or ""), row)
    seen: set[str] = set()
    for row in found:
        name = str(row["provider"] or "")
        seen.add(name)
        failure = latest.get(name)
        rows.append(
            {
                "provider": f"{similarity.PROVIDER_REMOTE}:{name}",
                "name": name,
                "requests": int(row["requests"] or 0),
                "failures": int(row["failures"] or 0),
                "last_error": str(failure["last_error"] or "") if failure is not None else "",
                "last_failure_at": str(failure["last_failure_at"] or "") if failure is not None else "",
                "daily_limit": int(record.daily_limit) if record is not None and record.name == name else None,
                "day": last,
            }
        )
    if record is not None and record.name not in seen:
        rows.append(
            {
                "provider": record.provider_name,
                "name": record.name,
                "requests": 0,
                "failures": 0,
                "last_error": "",
                "last_failure_at": "",
                "daily_limit": int(record.daily_limit),
                "day": last,
            }
        )
    return rows


# --- the interchangeability (ADR 0021 §4) ----------------------------------------------------------------------------

def model_family(model: str) -> str:
    """The family a model's name names: its last path segment, without a tag (``@cf/baai/bge-m3`` → ``bge-m3``)."""
    text = str(model or "").strip().lower()
    if not text:
        return ""
    text = text.rsplit("/", 1)[-1]
    return text.split(":", 1)[0]


def same_family(remote_model: str, local_model: str) -> bool:
    """Whether two model names are the same family, which is what makes a calibration worth running."""
    left, right = model_family(remote_model), model_family(local_model)
    return bool(left) and left == right


def measure_interchangeability(
    local_provider: similarity.SimilarityProvider,
    remote_provider: similarity.SimilarityProvider,
    *,
    texts: Sequence[str] = CALIBRATION_TEXTS,
) -> dict[str, Any]:
    """Embed the calibration set with both providers and measure every pair's cosine (ADR 0021 §4).

    The two are interchangeable only when **every** pair's cosine is at least
    :data:`INTERCHANGEABLE_MIN_COSINE`; one pair below it is enough to keep them separate. A provider that could not
    embed a text answers with an empty vector, whose cosine is 0.0, so a failure is never interchangeable.
    """
    samples = list(texts)
    left = local_provider.embed(samples)
    right = remote_provider.embed(samples)
    pairs: list[float] = []
    for index in range(min(len(left), len(right))):
        pairs.append(similarity.cosine_similarity(left[index], right[index]))
    minimum = min(pairs) if pairs else 0.0
    complete = len(left) == len(samples) and len(right) == len(samples) and len(pairs) == len(samples)
    return {
        "samples": len(samples),
        "pairs": len(pairs),
        "min_cosine": round(float(minimum), 6),
        "interchangeable": bool(complete and pairs and minimum >= INTERCHANGEABLE_MIN_COSINE),
        "threshold": INTERCHANGEABLE_MIN_COSINE,
        "local_provider": str(getattr(local_provider, "name", "")),
        "local_model": str(getattr(local_provider, "model", "")),
        "remote_provider": str(getattr(remote_provider, "name", "")),
        "remote_model": str(getattr(remote_provider, "model", "")),
    }


def record_interchangeability(conn: Any, measurement: Mapping[str, Any]) -> None:
    """Store one measurement, so the backup is a recorded fact and never an assumption (ADR 0021 §4)."""
    conn.execute(
        """INSERT INTO embedding_interchangeability(
               provider_a, model_a, provider_b, model_b, min_cosine, samples, interchangeable, measured_at)
           VALUES(?, ?, ?, ?, ?, ?, ?, datetime('now'))
           ON CONFLICT(provider_a, model_a, provider_b, model_b) DO UPDATE SET
               min_cosine=excluded.min_cosine,
               samples=excluded.samples,
               interchangeable=excluded.interchangeable,
               measured_at=excluded.measured_at""",
        (
            str(measurement.get("local_provider") or ""),
            str(measurement.get("local_model") or ""),
            str(measurement.get("remote_provider") or ""),
            str(measurement.get("remote_model") or ""),
            float(measurement.get("min_cosine") or 0.0),
            int(measurement.get("samples") or 0),
            1 if measurement.get("interchangeable") else 0,
        ),
    )


def interchangeable(
    conn: Any,
    local_provider: similarity.SimilarityProvider,
    remote_provider: similarity.SimilarityProvider,
) -> bool:
    """Whether the two providers were measured interchangeable, from the recorded row (never assumed)."""
    try:
        row = conn.execute(
            """SELECT interchangeable FROM embedding_interchangeability
               WHERE provider_a=? AND model_a=? AND provider_b=? AND model_b=?""",
            (
                str(getattr(local_provider, "name", "")),
                str(getattr(local_provider, "model", "")),
                str(getattr(remote_provider, "name", "")),
                str(getattr(remote_provider, "model", "")),
            ),
        ).fetchone()
    except Exception:  # noqa: BLE001 - a database migrated before the table existed has no measurement
        return False
    return bool(row is not None and int(row["interchangeable"] or 0))


def forget_interchangeability(conn: Any, name: str) -> int:
    """Delete every recorded measurement of one provider, and answer how many rows went.

    A measurement is a fact about one address and one model: when the owner adds the provider again with another
    address, another model or another preset, the old row no longer describes it, and a stale ``interchangeable=1``
    would let the local model back up a provider nobody measured. The commit forgets first and records what it
    measured, so a provider that could not be measured this time has no backup at all. ``name`` is the provider's own
    name (``work``) or its cache name (``remote:work``).
    """
    provider = str(name or "").strip()
    if provider and not provider.startswith(f"{similarity.PROVIDER_REMOTE}:"):
        provider = f"{similarity.PROVIDER_REMOTE}:{provider}"
    try:
        cursor = conn.execute(
            "DELETE FROM embedding_interchangeability WHERE provider_b=?", (provider,)
        )
    except Exception:  # noqa: BLE001 - a database migrated before the table existed has no measurement
        return 0
    return int(cursor.rowcount or 0)


def recorded_interchangeable(conn: Any, record: RemoteRecord) -> bool:
    """Whether a recorded measurement says this provider is interchangeable with the local model that is active now.

    It reads the table and the recorded model, so a caller that only reports the state (``status``, ``embeddings
    show``) never probes the local runtime: the measurement is a stored fact, and a provider that was never measured
    is not interchangeable. The local side is the model the consent path recorded under ``embedding_model``: a
    measurement against another local model, or against no recorded one, is not this machine's backup.
    """
    from agi_maestro import embedding_settings

    try:
        active = embedding_settings.read_model_ref(conn)
    except Exception:  # noqa: BLE001 - a database without the table has no recorded model
        return False
    if not active:
        return False
    try:
        row = conn.execute(
            """SELECT interchangeable FROM embedding_interchangeability
               WHERE provider_b=? AND model_b=? AND model_a=? AND interchangeable=1 LIMIT 1""",
            (record.provider_name, record.model, str(active)),
        ).fetchone()
    except Exception:  # noqa: BLE001 - a database migrated before the table existed has no measurement
        return False
    return row is not None


# --- the provider selection (ADR 0021 §5) ----------------------------------------------------------------------------

def _local_provider(conn: Any | None) -> similarity.SimilarityProvider | None:
    """The local model provider when the runtime and a verified model are present, else ``None``."""
    provider, _notice = similarity.provider_for_choice(similarity.PROVIDER_LOCAL, conn=conn)
    if str(getattr(provider, "name", "")) == similarity.PROVIDER_OLLAMA:
        return provider
    return None


def fallback_provider(
    conn: Any | None, remote: similarity.SimilarityProvider
) -> similarity.SimilarityProvider:
    """The provider that serves when the remote one cannot: the interchangeable local one, else deterministic.

    The local provider backs the remote one up only when the two were measured interchangeable (ADR 0021 §4); a
    local model of another family is a different model, and its vectors are never compared with the remote's.
    """
    local = _local_provider(conn)
    if local is not None and conn is not None and interchangeable(conn, local, remote):
        return local
    return similarity.DeterministicShingleProvider()


def _with_partner(
    provider: similarity.SimilarityProvider, partner: similarity.SimilarityProvider
) -> similarity.SimilarityProvider:
    """The fallback provider, reading its interchangeable partner's cached vectors too (ADR 0021 §4).

    A provider that serves in place of the remote one is the same model in another place, so the cache lookup reads
    the remote's key as well: a provider change between two interchangeable models re-embeds nothing.
    """
    if not bool(getattr(provider, "uses_cache", False)):
        return provider
    try:
        provider.cache_partners = (partner,)  # type: ignore[attr-defined]
    except (AttributeError, TypeError):  # pragma: no cover - a provider that refuses the attribute
        return provider
    return provider


class _NotedFallback(similarity.SimilarityProvider):
    """The provider that serves in place of the remote one, noting why on the first real call (ADR 0021 §5).

    ``status``, ``embeddings show`` and the GUI's choice document build the provider on every read, and a read must
    never write: the reason the remote provider is not serving is recorded when matching really embeds something —
    the merge, the learning pass or the re-embed — and at most once per run and per day, so the alert's count is the
    number of attempts and not the number of reads. Everything else is the fallback's own: its name, its model, its
    threshold, whether it caches and the partners it reads.
    """

    def __init__(
        self,
        provider: similarity.SimilarityProvider,
        remote: RemoteEmbeddingProvider,
        reason: str,
    ) -> None:
        self._provider = provider
        self._remote = remote
        self._reason = str(reason or "")
        self.name = str(getattr(provider, "name", ""))
        self.model = str(getattr(provider, "model", ""))
        self.last_error = ""

    @property
    def uses_cache(self) -> bool:  # type: ignore[override]
        """Whether the provider that serves stores its vectors."""
        return bool(getattr(self._provider, "uses_cache", False))

    @property
    def threshold(self) -> float:  # type: ignore[override]
        """The similarity at or above which two findings merge, in the space that serves now."""
        try:
            return float(getattr(self._provider, "threshold", similarity.MERGE_THRESHOLD))
        except (TypeError, ValueError):
            return similarity.MERGE_THRESHOLD

    @property
    def cache_partners(self) -> tuple[similarity.SimilarityProvider, ...]:  # type: ignore[override]
        """The providers whose cached vectors the one that serves may read."""
        return tuple(getattr(self._provider, "cache_partners", ()) or ())

    @cache_partners.setter
    def cache_partners(self, value: tuple[similarity.SimilarityProvider, ...]) -> None:
        self._provider.cache_partners = value  # type: ignore[attr-defined]

    def _note(self) -> None:
        """Record the reason the remote provider is not serving, once, now that a call is really made."""
        self._remote.note_failure(self._reason)

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        """The fallback's vectors, and the reason the remote one is not serving is recorded first."""
        self._note()
        return self._provider.embed(texts)

    def similarity(self, left: str, right: str) -> float:
        """The fallback's similarity, and the reason the remote one is not serving is recorded first."""
        self._note()
        return self._provider.similarity(left, right)


def provider_for_choice(
    conn: Any | None = None,
    *,
    home: Path | str | None = None,
    config: Mapping[str, Any] | None = None,
    http: HttpFn | None = None,
) -> tuple[similarity.SimilarityProvider, str]:
    """The remote provider the stored choice selects, and the notice the caller shows (ADR 0021 §5).

    ``remote`` is never chosen by the program: this runs only when the owner's own answer is ``remote``. A provider
    that is not configured, whose key file is missing, or whose daily limit is already reached is not used: matching
    falls back to the interchangeable local provider when there is one and to the deterministic method otherwise, and
    the notice says why. A provider that fails while it serves falls back the same way, and the run's report and the
    alert name the cause; a remote failure never fails an audit.

    A missing key file is a failure like any other, and the ``embedding_remote_failed`` alert names it — but it is
    recorded when matching really embeds something, never here: ``status``, ``embeddings show`` and the GUI's choice
    document call this on every read, and a read must not write (ADR 0021 §5).
    """
    data_home = Path(home) if home is not None else paths.app_home()
    record = read_record(config)
    if record is None:
        return similarity.DeterministicShingleProvider(), NOT_CONFIGURED_REASON
    key = read_key(data_home, record.name)
    remote = RemoteEmbeddingProvider(record, key or "", conn=conn, http=http)
    if key is None:
        fallback = _with_partner(fallback_provider(conn, remote), remote)
        return _NotedFallback(fallback, remote, KEY_MISSING_REASON), KEY_MISSING_REASON
    fallback = fallback_provider(conn, remote)
    if remote.limit_reached():
        return _with_partner(fallback, remote), LIMIT_REACHED_REASON
    return RemoteWithFallback(remote, fallback), ""


# --- what one audit sends, and the re-embed (ADR 0021 §4) ------------------------------------------------------------

def outbound_text(
    finding: Mapping[str, Any],
    repo_path: Path | None = None,
    *,
    home: Any = None,
    data_dir: Any = None,
) -> str:
    """The text a finding is sent as: ``finding_text`` (already redacted) through ``redact_for_publish``.

    ``redact_for_publish`` masks the audited repository, the owner's home directory, the program's data directory,
    every other absolute machine path and the operating-system user name (ADR 0020 §6), so what leaves the machine
    names neither the machine nor its owner (ADR 0021 §3). This is the one function every path that sends a finding's
    text uses — the live merge, the learning pass, the re-embed and the estimates — and
    :func:`agi_maestro.similarity.space_text` is the one decision of which text a provider is given, so the text a
    provider embeds is the text the cache key was built for.

    ``home`` is the owner's home directory (``paths.user_home()``) and ``data_dir`` the program's data directory
    (``paths.app_home()``); the two are masked as themselves, so a data directory outside the home is masked too.
    """
    return outbound_from_text(
        similarity.finding_text(finding, repo_path), repo_path, home=home, data_dir=data_dir
    )


def outbound_from_text(
    text: Any,
    repo_path: Path | None = None,
    *,
    home: Any = None,
    data_dir: Any = None,
) -> str:
    """One finding's local text as it leaves the machine: ``redact_for_publish`` with this machine's own paths.

    :func:`outbound_text` is this function applied to :func:`agi_maestro.similarity.finding_text`; a caller that
    already built the local text (the merge reads a snippet once) calls this one directly, so the text is built once
    and the cache key still hashes exactly what was sent.
    """
    return redaction.redact_for_publish(
        str(text or ""),
        home=Path(home) if home is not None else paths.user_home(),
        data_dir=Path(data_dir) if data_dir is not None else paths.app_home(),
        repo=repo_path,
        user=_user_name(),
    )


def _user_name() -> str:
    """The operating-system user's name, which a published text never carries."""
    import getpass

    try:
        return str(getpass.getuser() or "")
    except Exception:  # noqa: BLE001 - a name that cannot be read is no name
        return ""


def audit_estimate(conn: Any, *, home: Any = None, data_dir: Any = None) -> dict[str, Any]:
    """What one audit's matching would send: the number of texts, their length and the requests they cost.

    The count is the newest run's findings, which is what the next audit of that project looks like; without a run it
    is :data:`DEFAULT_AUDIT_TEXTS`, and the answer says it is an estimate. The snippet is not read here (no repository
    is opened), so the length is the header's: the estimate is a floor, and it says so. A finding of a project whose
    ``embeddings_remote`` is ``never`` is not counted: it is never sent, so it costs nothing.
    """
    texts = 0
    characters = 0
    source = "an estimate: the database has no run to count"
    try:
        row = conn.execute(
            "SELECT run_id FROM audit_runs ORDER BY COALESCE(started_at, '') DESC, rowid DESC LIMIT 1"
        ).fetchone()
    except Exception:  # noqa: BLE001 - a database without the table has no run to count
        row = None
    if row is not None:
        rows = conn.execute(
            f"""SELECT f.title, f.check_id, f.file_path FROM findings f
                  LEFT JOIN projects p ON p.project_key = f.project_key
                 WHERE f.run_id=? AND f.merged_into_finding_id IS NULL
                   AND ({_REMOTE_ALLOWED_SQL})""",
            (str(row["run_id"]),),
        ).fetchall()
        for finding in rows:
            text = outbound_text(dict(finding), None, home=home, data_dir=data_dir)
            texts += 1
            characters += len(text)
        if texts:
            source = f"the newest run ({row['run_id']})"
        else:
            # The run exists but counts nothing: no finding, all merged away, or every project set to `never`. The
            # counts stay the default estimate, and the reason must not claim there is no run at all.
            source = "an estimate: the newest run has nothing that would be sent"
    if not texts:
        texts = DEFAULT_AUDIT_TEXTS
        characters = texts * DEFAULT_TEXT_CHARS
    requests = max(1, math.ceil(texts / EMBED_BATCH_SIZE))
    return {
        "texts": texts,
        "characters": characters,
        "requests": requests,
        "source": source,
        "tokens": max(1, characters // CHARS_PER_TOKEN),
    }


def cost_estimate(record: RemoteRecord, estimate: Mapping[str, Any]) -> dict[str, Any]:
    """The share of the provider's daily limit one audit's matching would spend, and its rough token count."""
    requests = int(estimate.get("requests") or 0)
    limit = max(1, int(record.daily_limit))
    return {
        "requests": requests,
        "daily_limit": limit,
        "share_of_daily_limit": round(requests / limit, 4),
        "tokens": int(estimate.get("tokens") or 0),
        "note": PRESET_TABLE.get(record.preset, PRESET_TABLE[PRESET_CUSTOM]).cost_note,
    }


def probe(record: RemoteRecord, key: str, *, http: HttpFn | None = None) -> dict[str, Any]:
    """Embed the two fixed probe texts through the provider and report what the preview must name (ADR 0021 §2).

    It answers the vector's size, the time the call took and the reason it failed, and it stores nothing: the
    provider is built without a connection, so no usage row is written and no vector is cached.
    """
    provider = RemoteEmbeddingProvider(record, key, conn=None, http=http, count=False)
    started = time.monotonic()
    vectors = provider.embed(list(PROBE_TEXTS))
    elapsed = (time.monotonic() - started) * 1000.0
    sizes = [len(vector) for vector in vectors if vector]
    return {
        "ok": bool(sizes) and not provider.last_error,
        "vector_size": sizes[0] if sizes else 0,
        "vectors": len(sizes),
        "latency_ms": round(float(elapsed), 1),
        "requests": int(provider.requests),
        "status": int(provider.last_status),
        "error": provider.last_error,
    }


def _reembed_findings(conn: Any) -> list[dict[str, Any]]:
    """The findings a provider change re-embeds: the open and recently decided runs' (ADR 0021 §4).

    A finding of a project whose ``embeddings_remote`` is ``never`` is not here: its text never leaves the machine, so
    there is nothing to re-embed for it, whatever the stored choice is.
    """
    placeholders = ",".join("?" for _ in OPEN_RUN_STATUSES)
    sql = f"""
        SELECT f.finding_id, f.title, f.check_id, f.file_path, f.line_start, f.line_end, f.run_id,
               p.repo_path AS repo_path
          FROM findings f
          JOIN audit_runs r ON r.run_id = f.run_id
          LEFT JOIN projects p ON p.project_key = f.project_key
         WHERE f.merged_into_finding_id IS NULL
           AND ({_REMOTE_ALLOWED_SQL})
           AND (r.status IN ({placeholders})
                OR COALESCE(r.finished_at, r.started_at) >= datetime('now', ?))
         ORDER BY f.run_id, f.finding_id
    """
    try:
        rows = conn.execute(sql, (*OPEN_RUN_STATUSES, f"-{REEMBED_RECENT_DAYS} days")).fetchall()
    except Exception:  # noqa: BLE001 - a database without the tables has nothing to re-embed
        return []
    return [dict(row) for row in rows]


def reembed_plan(
    conn: Any, provider: similarity.SimilarityProvider, *, home: Any = None, data_dir: Any = None
) -> dict[str, Any]:
    """What a provider or model change re-embeds: the findings, the texts and the requests they cost.

    The texts are deduplicated, because the cache is keyed by the text's hash: two findings with the same text are one
    request. The plan is what the preview states and what the job runs, and it is computed once: the job hands it to
    :func:`reembed` instead of reading every finding's snippet a second time.

    Each text is the one the live path builds for this provider (``similarity.space_text``): the outbound text only
    when the provider sends its text off the machine, and the local text otherwise. The key is the hash of the
    finding's canonical text (``similarity.finding_text``), which is the key the live merge reads, so the vectors this
    job writes are the ones matching reads back (ADR 0021 §4).
    """
    findings = _reembed_findings(conn)
    texts: dict[str, str] = {}
    for finding in findings:
        repo_path = Path(str(finding["repo_path"])) if finding.get("repo_path") else None
        local = similarity.finding_text(finding, repo_path)
        text = similarity.space_text(
            local, provider, repo_path=repo_path, home=home, data_dir=data_dir
        )
        texts.setdefault(similarity.text_hash(local), text)
    requests = max(1, math.ceil(len(texts) / EMBED_BATCH_SIZE)) if texts else 0
    return {
        "findings": len(findings),
        "texts": len(texts),
        "requests": requests,
        "provider": str(getattr(provider, "name", "")),
        "model": str(getattr(provider, "model", "")),
        "texts_by_hash": texts,
    }


def reembed(
    conn: Any,
    provider: similarity.SimilarityProvider,
    *,
    home: Any = None,
    data_dir: Any = None,
    plan: Mapping[str, Any] | None = None,
    batch_size: int = EMBED_BATCH_SIZE,
    after_batch: Callable[[], None] | None = None,
) -> dict[str, Any]:
    """Embed the plan's texts through the provider and fill the cache, and answer what it did (ADR 0021 §4).

    A provider that cannot embed a text answers with an empty vector, which is never stored: the answer counts the
    texts it embedded and the ones it could not, and the job reports both. Nothing here fails an audit: the job's own
    state is the record.

    ``plan`` is the plan the preview computed; without it the plan is computed here. The texts go in batches of
    ``batch_size``, and ``after_batch`` runs after each one — the job commits the batch it finished and checks its
    cancellation there, so a cancelled re-embed keeps every batch it completed. A provider that falls back while it
    embeds is reported in ``notice``: the vectors it wrote are the fallback's, so the job never calls that a success.

    Each vector is stored under the plan's key — the hash of the finding's canonical text — so the live merge reads
    it back whatever the provider embedded (ADR 0021 §4).
    """
    computed = dict(plan) if plan is not None else reembed_plan(conn, provider, home=home, data_dir=data_dir)
    pairs = list(computed.pop("texts_by_hash", {}).items())
    texts = [text for _digest, text in pairs]
    digests = [digest for digest, _text in pairs]
    embedded = 0
    failed = 0
    size = max(1, int(batch_size))
    for start in range(0, len(texts), size):
        vectors = similarity.embed_with_cache(
            conn, provider, texts[start:start + size], digests=digests[start:start + size]
        )
        embedded += sum(1 for vector in vectors if vector)
        failed += sum(1 for vector in vectors if not vector)
        if after_batch is not None:
            after_batch()
    return {
        **computed,
        "embedded": embedded,
        "failed": failed,
        "notice": str(getattr(provider, "fallback_reason", "") or ""),
        "serving": str(getattr(provider, "serving", "") or getattr(provider, "name", "")),
    }


def enqueue_reembed(
    db_path: Path | str,
    *,
    provider: str = "",
    model: str = "",
    trigger: str = "gui",
) -> dict[str, Any]:
    """Queue the ``embeddings_reembed`` Engine job a provider or model change needs (ADR 0021 §4)."""
    from agi_maestro.engine import jobs
    from agi_maestro.engine.reembed import EMBEDDINGS_REEMBED_KIND

    return jobs.enqueue(
        Path(db_path),
        EMBEDDINGS_REEMBED_KIND,
        payload={"provider": str(provider), "model": str(model), "trigger": str(trigger)},
        dedupe_key="embeddings_reembed",
    )
