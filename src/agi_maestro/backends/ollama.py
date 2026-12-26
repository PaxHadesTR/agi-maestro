"""Ollama (local models) backend (ADR 0011).

Talks to the local Ollama REST API using ``urllib.request`` only (no third-party HTTP clients).
Only loopback hosts are permitted; non-loopback ``OLLAMA_HOST`` values are noted by ``discover()``
and rejected with ``POLICY_DENIED`` on ``dispatch()``.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import shutil
import socket
import subprocess
import urllib.error
import urllib.parse
import urllib.request
from pathlib import Path
from typing import Any, Callable, Mapping

from agi_maestro import osplatform, paths, redaction
from agi_maestro.backends.base import (
    UNKNOWN_FAMILY,
    AttestationLevel,
    Backend,
    Capabilities,
    Discovery,
    DispatchRequest,
    DispatchResult,
    DispatchStatus,
    ModelInfo,
    QuotaReading,
    canonical_line,
)

DEFAULT_BASE_URL = "http://127.0.0.1:11434"
DEFAULT_PORT = 11434
DEFAULT_CHAT_TIMEOUT_SECONDS = 600.0
_PROBE_TIMEOUT_SECONDS = 5.0

HttpFn = Callable[[str, str, dict[str, Any] | None, float], tuple[int, Any, str]]
RunnerFn = Callable[[list[str], float], tuple[int, str, str]]
WhichFn = Callable[[str], str | None]

_CLI_VERSION_RE = re.compile(
    r"(?:ollama\s+version\s+is|client\s+version\s+is)\s+([0-9]+(?:\.[0-9A-Za-z._-]+)*)",
    re.IGNORECASE,
)
# What a ref's slug may not carry (`base._REF_RE`): a tag from the Hub (`hf.co/org/model:Q4`) or a namespace is
# spelled with it, so every such character is a dash in the slug.
_SLUG_UNSAFE_RE = re.compile(r"[^a-z0-9._-]")

_FAMILY_PREFIXES: tuple[tuple[str, str], ...] = (
    ("qwen", "qwen"),
    ("llama", "llama"),
    ("gemma", "gemma"),
    ("mistral", "mistral"),
    ("mixtral", "mistral"),
    ("devstral", "mistral"),
    ("deepseek", "deepseek"),
    ("glm", "glm"),
    ("phi", "phi"),
    ("gpt-oss", "gpt"),
)


def _is_loopback_host(hostname: str) -> bool:
    low = hostname.strip().lower()
    if not low:
        return False
    if low == "localhost" or low.endswith(".localhost"):
        return True
    try:
        return ipaddress.ip_address(low).is_loopback
    except ValueError:
        return False


def parse_ollama_host(raw_host: str | None) -> tuple[str, bool, str | None]:
    """Parse ``OLLAMA_HOST`` into ``(base_url, is_loopback, error_note)``.

    ``0.0.0.0`` is mapped to ``127.0.0.1``. Only loopback hosts are allowed.
    """
    raw = (raw_host or "").strip()
    if not raw:
        return DEFAULT_BASE_URL, True, None

    candidate = raw
    if "://" not in candidate:
        if candidate.startswith("["):
            candidate = f"http://{candidate}"
        elif candidate.count(":") > 1:
            candidate = f"http://[{candidate}]"
        else:
            candidate = f"http://{candidate}"

    try:
        parsed = urllib.parse.urlparse(candidate)
        scheme = (parsed.scheme or "http").lower()
        hostname = (parsed.hostname or "").lower()
        port = parsed.port
    except ValueError:
        return DEFAULT_BASE_URL, False, f"invalid OLLAMA_HOST: {redaction.redact_text(raw)}"

    if scheme not in ("http", "https") or not hostname:
        return DEFAULT_BASE_URL, False, f"invalid OLLAMA_HOST: {redaction.redact_text(raw)}"

    if hostname == "0.0.0.0":
        hostname = "127.0.0.1"

    host_fmt = f"[{hostname}]" if ":" in hostname else hostname
    port_out = port if port is not None else DEFAULT_PORT
    base_url = f"{scheme}://{host_fmt}:{port_out}"

    if not _is_loopback_host(hostname):
        return base_url, False, f"non-loopback OLLAMA_HOST is not allowed ({base_url})"

    return base_url, True, None


def _map_family(raw_family: Any) -> str:
    if not isinstance(raw_family, str):
        return UNKNOWN_FAMILY
    low = raw_family.strip().lower()
    if not low:
        return UNKNOWN_FAMILY
    for prefix, canonical in _FAMILY_PREFIXES:
        if low.startswith(prefix):
            return canonical
    return UNKNOWN_FAMILY


def _tag_slug(name: str) -> str:
    """A tag's ref slug: every character outside ``[a-z0-9._-]`` becomes ``-``, and a leading non-alphanumeric goes.

    ``hf.co/org/Model-GGUF:Q4`` is ``hf.co-org-model-gguf-q4``, so the ref parses (``base._REF_RE``) and a dispatch
    finds the tag by it. The tag keeps its own name as ``provider_model_id``, and that name is what a dispatch sends.
    """
    slug = _SLUG_UNSAFE_RE.sub("-", str(name or "").strip().lower())
    return slug.lstrip("._-")


def _parse_cli_version(output: str) -> str | None:
    match = _CLI_VERSION_RE.search(output or "")
    return match.group(1) if match else None


def _int_or_zero(value: Any) -> int:
    if isinstance(value, bool):
        return 0
    if isinstance(value, int):
        return value
    return 0


def _is_timeout_error(error_text: str) -> bool:
    # Only the transport layer's own marker: other errors that mention a timeout are failures, not timeouts.
    return error_text.startswith("timeout:")


def _default_http(
    method: str,
    url: str,
    body: dict[str, Any] | None,
    timeout: float,
) -> tuple[int, Any, str]:
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"

    req = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        # No proxy, whatever the environment says: audited code must never leave the machine (loopback only).
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        with opener.open(req, timeout=timeout) as resp:
            raw = resp.read().decode("utf-8", errors="replace")
            parsed = json.loads(raw) if raw.strip() else None
            return int(resp.status), parsed, ""
    except urllib.error.HTTPError as exc:
        raw = ""
        try:
            raw = exc.read().decode("utf-8", errors="replace")
        except Exception:
            pass
        parsed = None
        if raw.strip():
            try:
                parsed = json.loads(raw)
            except ValueError:
                parsed = None
        return int(exc.code), parsed, redaction.redact_text(raw or str(exc))
    except (TimeoutError, socket.timeout) as exc:
        return 0, None, f"timeout: {redaction.sanitize_exception(exc)}"
    except urllib.error.URLError as exc:
        if isinstance(exc.reason, (TimeoutError, socket.timeout)):
            return 0, None, f"timeout: {redaction.sanitize_exception(exc)}"
        return 0, None, redaction.sanitize_exception(exc)
    except Exception as exc:
        return 0, None, redaction.sanitize_exception(exc)


def _default_runner(cmd: list[str], timeout: float) -> tuple[int, str, str]:
    proc = subprocess.run(
        cmd,
        capture_output=True,
        text=True,
        timeout=timeout,
        encoding="utf-8",
        errors="replace",
        **osplatform.no_window_kwargs(),
    )
    return int(proc.returncode), proc.stdout or "", proc.stderr or ""


class OllamaBackend(Backend):
    """Backend for local Ollama models via the Ollama REST API."""

    name = "ollama"
    # No [backends.ollama] settings: its __init__ takes no count, price or timeout.
    SETTINGS: Mapping[str, tuple[str, type]] = {}

    def __init__(
        self,
        *,
        http: HttpFn | None = None,
        runner: RunnerFn | None = None,
        which: WhichFn | None = None,
        base_url: str | None = None,
    ) -> None:
        self._http: HttpFn = http if http is not None else _default_http
        self._runner: RunnerFn = runner if runner is not None else _default_runner
        self._which: WhichFn = which if which is not None else shutil.which
        self._explicit_base_url = base_url

    @property
    def capabilities(self) -> Capabilities:
        # ``local`` only when the endpoint is verified loopback (ADR 0016 §3): a non-loopback ``OLLAMA_HOST`` is
        # refused on dispatch, and it must never be treated as a machine-local model for runtime log templates.
        return Capabilities(
            read_only_mode=True,
            native_schema_output=True,
            read_only_search=False,
            attestation=AttestationLevel.LOCAL,
            session_resume=False,
            web_access=False,
            reports_cost=False,
            local=self._resolve_base_url()[1],
        )

    def _resolve_base_url(self) -> tuple[str, bool, str | None]:
        raw = self._explicit_base_url if self._explicit_base_url is not None else os.environ.get("OLLAMA_HOST")
        return parse_ollama_host(raw)

    def _resolve_executable(self) -> Path | None:
        """The ``ollama`` binary: on ``PATH`` first, then at the platform's default install path (ADR 0016 §4).

        A user-local install is not on ``PATH``, and reporting it as missing hides the models a running server offers.
        ``self._which`` is the PATH seam and ``paths.ollama_default_executables`` the paths one, so a test replaces the
        one it means and no real binary is run.
        """
        try:
            found = self._which("ollama")
        except Exception:  # noqa: BLE001 - a broken PATH lookup is "not found"
            found = None
        if found:
            return Path(found)
        for candidate in paths.ollama_default_executables():
            try:
                if candidate.is_file():
                    return candidate
            except OSError:
                continue
        return None

    def advisor_executable(self) -> Path | None:
        return self._resolve_executable()

    def _call_http(
        self,
        method: str,
        url: str,
        body: dict[str, Any] | None,
        timeout: float,
    ) -> tuple[int, Any, str]:
        try:
            return self._http(method, url, body, timeout)
        except (TimeoutError, socket.timeout) as exc:
            return 0, None, f"timeout: {redaction.sanitize_exception(exc)}"
        except Exception as exc:
            return 0, None, redaction.sanitize_exception(exc)

    def _fetch_tags(
        self,
        base_url: str,
        timeout: float,
    ) -> tuple[int, dict[str, tuple[str, str, str]], dict[str, tuple[str, str]], str]:
        """Return ``(http_status, by_slug, by_name, error_text)`` from ``/api/tags``."""
        status, data, err = self._call_http("GET", f"{base_url}/api/tags", None, timeout)
        if status != 200 or not isinstance(data, dict):
            return status, {}, {}, err

        models_raw = data.get("models")
        if not isinstance(models_raw, list):
            return status, {}, {}, ""

        by_slug: dict[str, tuple[str, str, str]] = {}
        by_name: dict[str, tuple[str, str]] = {}
        for item in models_raw:
            if not isinstance(item, dict):
                continue
            raw_name = item.get("name") or item.get("model")
            if not isinstance(raw_name, str) or not raw_name.strip():
                continue
            original_name = raw_name.strip()
            slug = _tag_slug(original_name)
            details = item.get("details")
            raw_family = details.get("family") if isinstance(details, dict) else None
            family = _map_family(raw_family)
            # Quantisations of one model are one line: the base name and the parameter size, not the tag.
            raw_size = details.get("parameter_size") if isinstance(details, dict) else None
            base_name = original_name.split(":", 1)[0]
            if isinstance(raw_size, str) and raw_size.strip():
                line = canonical_line(f"{base_name}-{raw_size.strip()}")
            else:
                line = canonical_line(original_name.replace(":", "-"))
            by_slug[slug] = (original_name, family, line)
            by_name[original_name] = (family, line)
        return status, by_slug, by_name, ""

    def discover(self) -> Discovery:
        try:
            base_url, is_loopback, host_note = self._resolve_base_url()
            notes: list[str] = [f"base_url: {base_url}"]

            executable: Path | None = None
            try:
                executable = self._resolve_executable()
            except Exception:  # noqa: BLE001 - a probe that fails reports no binary
                executable = None

            server_reachable = False
            server_version: str | None = None
            if is_loopback:
                status, data, _ = self._call_http("GET", f"{base_url}/api/version", None, _PROBE_TIMEOUT_SECONDS)
                if status == 200 and isinstance(data, dict):
                    server_reachable = True
                    raw_ver = data.get("version")
                    if isinstance(raw_ver, str) and raw_ver.strip():
                        server_version = raw_ver.strip()
                else:
                    notes.append("server not running")
            else:
                notes.append(host_note or "non-loopback OLLAMA_HOST is not allowed")

            cli_version: str | None = None
            if server_version is None and executable is not None:
                try:
                    _, stdout, stderr = self._runner([str(executable), "--version"], _PROBE_TIMEOUT_SECONDS)
                    cli_version = _parse_cli_version(f"{stdout}\n{stderr}")
                except Exception:
                    cli_version = None

            return Discovery(
                backend=self.name,
                installed=(executable is not None) or server_reachable,
                executable=executable,
                version=server_version or cli_version,
                logged_in=None,
                plan=None,
                notes=tuple(notes),
            )
        except Exception as exc:
            return Discovery(
                backend=self.name,
                installed=False,
                notes=(redaction.sanitize_exception(exc),),
            )

    def list_models(self) -> list[ModelInfo]:
        try:
            base_url, is_loopback, _ = self._resolve_base_url()
            if not is_loopback:
                return []

            status, by_slug, _, _ = self._fetch_tags(base_url, _PROBE_TIMEOUT_SECONDS)
            if status != 200:
                return []

            models: list[ModelInfo] = []
            for slug, (original_name, family, line) in by_slug.items():
                try:
                    info = ModelInfo(
                        ref=f"{self.name}:{slug}",
                        provider_model_id=original_name,
                        family=family,
                        line=line,
                        effort=None,
                        context_tokens=None,
                        quota_pool="local",
                    )
                except ValueError:
                    continue
                models.append(info)
            return models
        except Exception:
            return []

    def read_quota(self) -> list[QuotaReading]:
        try:
            base_url, is_loopback, _ = self._resolve_base_url()
            if not is_loopback:
                return [QuotaReading.unknown("local", source="ollama")]

            status, data, _ = self._call_http("GET", f"{base_url}/api/version", None, _PROBE_TIMEOUT_SECONDS)
            if status == 200 and isinstance(data, dict):
                return [QuotaReading(pool="local", percent_left=100.0, source="ollama (local, no quota)")]
            return [QuotaReading.unknown("local", source="ollama")]
        except Exception:
            return [QuotaReading.unknown("local", source="ollama")]

    def dispatch(self, request: DispatchRequest) -> DispatchResult:
        try:
            backend_name, sep, slug = request.model_ref.partition(":")
            if backend_name != self.name or not sep or not slug:
                return DispatchResult(
                    status=DispatchStatus.POLICY_DENIED,
                    requested_model=request.model_ref,
                    error_message=f"unsupported model ref for ollama backend: {request.model_ref}",
                )

            if not request.read_only:
                return DispatchResult(
                    status=DispatchStatus.POLICY_DENIED,
                    requested_model=request.model_ref,
                    error_message="ollama write dispatch arrives in phase 3",
                )

            base_url, is_loopback, host_note = self._resolve_base_url()
            if not is_loopback:
                return DispatchResult(
                    status=DispatchStatus.POLICY_DENIED,
                    requested_model=request.model_ref,
                    error_message=host_note or "non-loopback OLLAMA_HOST is not allowed",
                )

            timeout = float(
                request.timeout_seconds
                if request.timeout_seconds is not None
                else DEFAULT_CHAT_TIMEOUT_SECONDS
            )

            tag_status, by_slug, by_name, tag_err = self._fetch_tags(base_url, min(timeout, _PROBE_TIMEOUT_SECONDS))
            if tag_status == 0:  # a slow or absent model listing is an unavailable server: fall back
                return DispatchResult(
                    status=DispatchStatus.UNAVAILABLE,
                    requested_model=request.model_ref,
                    error_message=redaction.redact_text(tag_err) or "server not running",
                )
            if 500 <= tag_status < 600:
                return DispatchResult(
                    status=DispatchStatus.UNAVAILABLE,
                    requested_model=request.model_ref,
                    error_message=redaction.redact_text(tag_err) or f"HTTP {tag_status}",
                )
            if tag_status != 200:
                return DispatchResult(
                    status=DispatchStatus.FAILED,
                    requested_model=request.model_ref,
                    error_message=redaction.redact_text(tag_err) or f"HTTP {tag_status}",
                )

            tag_entry = by_slug.get(slug.lower())
            if tag_entry is None:
                return DispatchResult(
                    status=DispatchStatus.UNAVAILABLE,
                    requested_model=request.model_ref,
                    error_message="model not pulled",
                )

            requested_tag, req_family, req_line = tag_entry
            payload: dict[str, Any] = {
                "model": requested_tag,
                "messages": [{"role": "user", "content": request.prompt}],
                "stream": False,
            }
            if request.json_schema is not None:
                payload["format"] = dict(request.json_schema)

            chat_status, chat_data, chat_err = self._call_http("POST", f"{base_url}/api/chat", payload, timeout)
            if chat_status == 0:
                if _is_timeout_error(chat_err):
                    return DispatchResult(
                        status=DispatchStatus.TIMEOUT,
                        requested_model=request.model_ref,
                        error_message=redaction.redact_text(chat_err),
                    )
                return DispatchResult(
                    status=DispatchStatus.UNAVAILABLE,
                    requested_model=request.model_ref,
                    error_message=redaction.redact_text(chat_err) or "server not running",
                )
            if 500 <= chat_status < 600:
                return DispatchResult(
                    status=DispatchStatus.UNAVAILABLE,
                    requested_model=request.model_ref,
                    error_message=redaction.redact_text(chat_err) or f"HTTP {chat_status}",
                )
            if chat_status == 404 and "not found" in chat_err.lower():
                return DispatchResult(
                    status=DispatchStatus.UNAVAILABLE,
                    requested_model=request.model_ref,
                    error_message="model not pulled",
                )
            if chat_status != 200 or not isinstance(chat_data, dict):
                return DispatchResult(
                    status=DispatchStatus.FAILED,
                    requested_model=request.model_ref,
                    error_message=redaction.redact_text(chat_err) or f"HTTP {chat_status}",
                )

            message = chat_data.get("message")
            text = message.get("content") if isinstance(message, dict) and isinstance(message.get("content"), str) else ""

            if not text.strip():
                return DispatchResult(
                    status=DispatchStatus.FAILED,
                    requested_model=request.model_ref,
                    error_message="ollama answered without message content",
                )

            structured_output: Any = None
            if request.json_schema is not None and text:
                try:
                    structured_output = json.loads(text)
                except (ValueError, TypeError):
                    structured_output = None

            input_tokens = _int_or_zero(chat_data.get("prompt_eval_count"))
            output_tokens = _int_or_zero(chat_data.get("eval_count"))
            raw_duration = chat_data.get("total_duration")
            duration_seconds = (
                float(raw_duration) / 1e9
                if isinstance(raw_duration, (int, float)) and not isinstance(raw_duration, bool)
                else 0.0
            )

            raw_observed = chat_data.get("model")
            observed_model = (
                raw_observed.strip()
                if isinstance(raw_observed, str) and raw_observed.strip()
                else None
            )

            if observed_model == requested_tag:
                result_status = DispatchStatus.OK
                attestation = AttestationLevel.LOCAL
                observed_family, observed_line = req_family, req_line
            else:
                result_status = DispatchStatus.MODEL_SUBSTITUTED
                attestation = AttestationLevel.LOCAL if observed_model is not None else AttestationLevel.REQUESTED_ONLY
                if observed_model is not None and observed_model in by_name:
                    observed_family, observed_line = by_name[observed_model]
                else:
                    observed_family, observed_line = UNKNOWN_FAMILY, ""

            details: dict[str, Any] = {}
            if "done_reason" in chat_data:
                details["done_reason"] = chat_data.get("done_reason")

            return DispatchResult(
                status=result_status,
                requested_model=request.model_ref,
                observed_model=observed_model,
                observed_family=observed_family,
                observed_line=observed_line,
                attestation=attestation,
                text=text,
                structured_output=structured_output,
                input_tokens=input_tokens,
                output_tokens=output_tokens,
                duration_seconds=duration_seconds,
                details=details,
            )
        except Exception as exc:
            return DispatchResult(
                status=DispatchStatus.FAILED,
                requested_model=request.model_ref,
                error_message=redaction.sanitize_exception(exc),
            )
