"""Tests for the Ollama backend using fake HTTP and runner callables (no sockets, no subprocesses)."""

from __future__ import annotations

from pathlib import Path
from typing import Any

import pytest

from agi_maestro.backends.base import (
    UNKNOWN_FAMILY,
    AttestationLevel,
    DispatchRequest,
    DispatchStatus,
)
from agi_maestro import paths
from agi_maestro.backends.ollama import OllamaBackend, parse_ollama_host


@pytest.fixture(autouse=True)
def _no_binary_at_the_developers_install_path(monkeypatch: pytest.MonkeyPatch) -> None:
    """The platform's default install paths are this machine's: a test that means a binary at one names it itself."""
    monkeypatch.setattr(paths, "ollama_default_executables", lambda env=None: ())


def _make_request(
    *,
    model_ref: str = "ollama:qwen3.6-35b",
    prompt: str = "Audit this function.",
    read_only: bool = True,
    json_schema: dict[str, Any] | None = None,
    timeout_seconds: int | None = 30,
) -> DispatchRequest:
    return DispatchRequest(
        prompt=prompt,
        model_ref=model_ref,
        cwd=Path("."),
        read_only=read_only,
        json_schema=json_schema,
        timeout_seconds=timeout_seconds,
    )


def _sample_tags_payload() -> dict[str, Any]:
    return {
        "models": [
            {
                "name": "qwen3.6:35b",
                "model": "qwen3.6:35b",
                "details": {"family": "qwen3"},
            },
            {
                "name": "llama3.2:latest",
                "model": "llama3.2:latest",
                "details": {"family": "llama"},
            },
            {
                "name": "gemma3:27b",
                "model": "gemma3:27b",
                "details": {"family": "gemma3"},
            },
            {
                "name": "devstral:24b",
                "model": "devstral:24b",
                "details": {"family": "devstral"},
            },
            {
                "name": "deepseek-r1:14b",
                "model": "deepseek-r1:14b",
                "details": {"family": "deepseek2"},
            },
            {
                "name": "glm4:9b",
                "model": "glm4:9b",
                "details": {"family": "glm4"},
            },
            {
                "name": "phi4:14b",
                "model": "phi4:14b",
                "details": {"family": "phi3"},
            },
            {
                "name": "gpt-oss:20b",
                "model": "gpt-oss:20b",
                "details": {"family": "gpt-oss"},
            },
            {
                "name": "custom-arch:7b",
                "model": "custom-arch:7b",
                "details": {"family": "mystery_arch"},
            },
            {
                "name": "INVALID/BAD NAME!",
                "model": "INVALID/BAD NAME!",
                "details": {"family": "qwen3"},
            },
        ]
    }


def test_capabilities() -> None:
    backend = OllamaBackend(http=lambda *_: (0, None, "unused"))
    caps = backend.capabilities
    assert backend.name == "ollama"
    assert caps.read_only_mode is True
    assert caps.native_schema_output is True
    assert caps.read_only_search is False
    assert caps.attestation is AttestationLevel.LOCAL
    assert caps.session_resume is False
    assert caps.web_access is False
    assert caps.reports_cost is False


def test_base_url_parsing_and_loopback_policy(monkeypatch: pytest.MonkeyPatch) -> None:
    assert parse_ollama_host(None) == ("http://127.0.0.1:11434", True, None)
    assert parse_ollama_host("") == ("http://127.0.0.1:11434", True, None)
    assert parse_ollama_host("127.0.0.1:11435") == ("http://127.0.0.1:11435", True, None)
    assert parse_ollama_host("http://localhost:11434") == ("http://localhost:11434", True, None)
    assert parse_ollama_host("0.0.0.0") == ("http://127.0.0.1:11434", True, None)
    assert parse_ollama_host("0.0.0.0:11436") == ("http://127.0.0.1:11436", True, None)

    url, is_loopback, note = parse_ollama_host("http://192.168.1.50:11434")
    assert url == "http://192.168.1.50:11434"
    assert is_loopback is False
    assert note is not None and "non-loopback" in note

    monkeypatch.setenv("OLLAMA_HOST", "https://remote.example.com:11434")
    called = False

    def fake_http(method: str, url: str, body: dict[str, Any] | None, timeout: float) -> tuple[int, Any, str]:
        nonlocal called
        called = True
        return 200, {}, ""

    backend = OllamaBackend(http=fake_http, which=lambda _: None)
    disc = backend.discover()
    assert called is False
    assert any("non-loopback" in n for n in disc.notes)
    assert backend.list_models() == []
    assert backend.read_quota()[0].is_known is False

    res = backend.dispatch(_make_request())
    assert res.status is DispatchStatus.POLICY_DENIED
    assert called is False


def test_discover_server_up(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OLLAMA_HOST", raising=False)

    def fake_http(method: str, url: str, body: dict[str, Any] | None, timeout: float) -> tuple[int, Any, str]:
        assert method == "GET"
        assert url == "http://127.0.0.1:11434/api/version"
        return 200, {"version": "0.40.3"}, ""

    backend = OllamaBackend(
        http=fake_http,
        runner=lambda cmd, timeout: (0, "ollama version is 0.40.3", ""),
        which=lambda name: "/usr/bin/ollama" if name == "ollama" else None,
    )
    disc = backend.discover()
    assert disc.backend == "ollama"
    assert disc.installed is True
    assert disc.executable == Path("/usr/bin/ollama")
    assert disc.version == "0.40.3"
    assert disc.logged_in is None
    assert disc.plan is None
    assert "base_url: http://127.0.0.1:11434" in disc.notes
    assert "server not running" not in disc.notes


def test_discover_server_down_with_cli_warning_form(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    warning_output = (
        "Warning: could not connect to a running Ollama instance\n"
        "Warning: client version is 0.40.3\n"
    )

    backend = OllamaBackend(
        http=lambda *_: (0, None, "connection refused"),
        runner=lambda cmd, timeout: (0, warning_output, ""),
        which=lambda name: "/usr/local/bin/ollama",
    )
    disc = backend.discover()
    assert disc.installed is True
    assert disc.executable == Path("/usr/local/bin/ollama")
    assert disc.version == "0.40.3"
    assert "server not running" in disc.notes


def test_discover_server_only_and_not_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OLLAMA_HOST", raising=False)

    server_only = OllamaBackend(
        http=lambda *_: (200, {"version": "0.40.3"}, ""),
        which=lambda _: None,
    )
    disc_up = server_only.discover()
    assert disc_up.installed is True
    assert disc_up.executable is None
    assert disc_up.version == "0.40.3"

    neither = OllamaBackend(
        http=lambda *_: (0, None, "connection refused"),
        which=lambda _: None,
    )
    disc_down = neither.discover()
    assert disc_down.installed is False
    assert disc_down.executable is None
    assert disc_down.version is None
    assert "server not running" in disc_down.notes


def test_list_models_mapping_families_and_invalid_skipped(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OLLAMA_HOST", raising=False)

    def fake_http(method: str, url: str, body: dict[str, Any] | None, timeout: float) -> tuple[int, Any, str]:
        assert url == "http://127.0.0.1:11434/api/tags"
        return 200, _sample_tags_payload(), ""

    backend = OllamaBackend(http=fake_http)
    models = backend.list_models()
    by_ref = {m.ref: m for m in models}

    assert "ollama:qwen3.6-35b" in by_ref
    qwen = by_ref["ollama:qwen3.6-35b"]
    assert qwen.provider_model_id == "qwen3.6:35b"
    assert qwen.family == "qwen"
    assert qwen.line == "qwen3-6-35b"
    assert qwen.effort is None
    assert qwen.quota_pool == "local"

    assert by_ref["ollama:llama3.2-latest"].family == "llama"
    assert by_ref["ollama:gemma3-27b"].family == "gemma"
    assert by_ref["ollama:devstral-24b"].family == "mistral"
    assert by_ref["ollama:deepseek-r1-14b"].family == "deepseek"
    assert by_ref["ollama:glm4-9b"].family == "glm"
    assert by_ref["ollama:phi4-14b"].family == "phi"
    assert by_ref["ollama:gpt-oss-20b"].family == "gpt"
    assert by_ref["ollama:custom-arch-7b"].family == UNKNOWN_FAMILY

    # Every tag is listed now, whatever its name carries (models-b-7): "INVALID/BAD NAME!" becomes this slug, and the
    # tag keeps its own name as the id a dispatch sends.
    assert by_ref["ollama:invalid-bad-name-"].provider_model_id == "INVALID/BAD NAME!"
    assert len(models) == 10


def test_list_models_server_down(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    backend = OllamaBackend(http=lambda *_: (0, None, "connection refused"))
    assert backend.list_models() == []


def test_read_quota_up_and_down(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OLLAMA_HOST", raising=False)

    up_backend = OllamaBackend(http=lambda *_: (200, {"version": "0.40.3"}, ""))
    q_up = up_backend.read_quota()
    assert len(q_up) == 1
    assert q_up[0].pool == "local"
    assert q_up[0].percent_left == 100.0
    assert q_up[0].source == "ollama (local, no quota)"

    down_backend = OllamaBackend(http=lambda *_: (0, None, "connection refused"))
    q_down = down_backend.read_quota()
    assert len(q_down) == 1
    assert q_down[0].pool == "local"
    assert q_down[0].percent_left is None
    assert q_down[0].source == "ollama"


def test_dispatch_success_without_and_with_schema(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    seen_payloads: list[dict[str, Any]] = []

    def fake_http(method: str, url: str, body: dict[str, Any] | None, timeout: float) -> tuple[int, Any, str]:
        if url.endswith("/api/tags"):
            return 200, _sample_tags_payload(), ""
        assert method == "POST"
        assert url == "http://127.0.0.1:11434/api/chat"
        assert body is not None
        seen_payloads.append(body)
        content = '{"ok": true}' if "format" in body else "Looks clean."
        return (
            200,
            {
                "model": "qwen3.6:35b",
                "message": {"role": "assistant", "content": content},
                "done": True,
                "done_reason": "stop",
                "total_duration": 2_500_000_000,
                "prompt_eval_count": 120,
                "eval_count": 45,
            },
            "",
        )

    backend = OllamaBackend(http=fake_http)

    plain_res = backend.dispatch(_make_request())
    assert plain_res.status is DispatchStatus.OK
    assert plain_res.text == "Looks clean."
    assert plain_res.structured_output is None
    assert plain_res.input_tokens == 120
    assert plain_res.output_tokens == 45
    assert plain_res.duration_seconds == pytest.approx(2.5)
    assert plain_res.observed_model == "qwen3.6:35b"
    assert plain_res.observed_family == "qwen"
    assert plain_res.observed_line == "qwen3-6-35b"
    assert plain_res.attestation is AttestationLevel.LOCAL
    assert plain_res.details == {"done_reason": "stop"}
    assert "format" not in seen_payloads[0]
    assert seen_payloads[0]["model"] == "qwen3.6:35b"
    assert seen_payloads[0]["stream"] is False

    schema = {"type": "object", "properties": {"ok": {"type": "boolean"}}, "required": ["ok"]}
    schema_res = backend.dispatch(_make_request(json_schema=schema))
    assert schema_res.status is DispatchStatus.OK
    assert schema_res.structured_output == {"ok": True}
    assert seen_payloads[1]["format"] == schema


def test_dispatch_model_substituted(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OLLAMA_HOST", raising=False)

    def fake_http(method: str, url: str, body: dict[str, Any] | None, timeout: float) -> tuple[int, Any, str]:
        if url.endswith("/api/tags"):
            return 200, _sample_tags_payload(), ""
        return (
            200,
            {
                "model": "llama3.2:latest",
                "message": {"role": "assistant", "content": "hi"},
                "done": True,
                "done_reason": "stop",
            },
            "",
        )

    backend = OllamaBackend(http=fake_http)
    res = backend.dispatch(_make_request(model_ref="ollama:qwen3.6-35b"))
    assert res.status is DispatchStatus.MODEL_SUBSTITUTED
    assert res.observed_model == "llama3.2:latest"
    assert res.observed_family == "llama"
    assert res.observed_line == "llama3-2-latest"


def test_dispatch_model_not_pulled_and_server_down(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OLLAMA_HOST", raising=False)

    not_pulled_backend = OllamaBackend(
        http=lambda method, url, body, timeout: (200, _sample_tags_payload(), "")
    )
    res_missing = not_pulled_backend.dispatch(_make_request(model_ref="ollama:missing-7b"))
    assert res_missing.status is DispatchStatus.UNAVAILABLE
    assert "not pulled" in res_missing.error_message

    down_backend = OllamaBackend(http=lambda *_: (0, None, "connection refused"))
    res_down = down_backend.dispatch(_make_request())
    assert res_down.status is DispatchStatus.UNAVAILABLE


def test_dispatch_5xx_and_timeout(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OLLAMA_HOST", raising=False)

    def http_5xx(method: str, url: str, body: dict[str, Any] | None, timeout: float) -> tuple[int, Any, str]:
        if url.endswith("/api/tags"):
            return 200, _sample_tags_payload(), ""
        return 503, None, "service unavailable"

    res_5xx = OllamaBackend(http=http_5xx).dispatch(_make_request())
    assert res_5xx.status is DispatchStatus.UNAVAILABLE

    def http_timeout(method: str, url: str, body: dict[str, Any] | None, timeout: float) -> tuple[int, Any, str]:
        if url.endswith("/api/tags"):
            return 200, _sample_tags_payload(), ""
        raise TimeoutError("timed out")

    res_timeout = OllamaBackend(http=http_timeout).dispatch(_make_request())
    assert res_timeout.status is DispatchStatus.TIMEOUT


def test_dispatch_write_and_foreign_refs_denied(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    called = False

    def fake_http(*_: Any) -> tuple[int, Any, str]:
        nonlocal called
        called = True
        return 200, {}, ""

    backend = OllamaBackend(http=fake_http)

    res_write = backend.dispatch(_make_request(read_only=False))
    assert res_write.status is DispatchStatus.POLICY_DENIED
    assert "phase 3" in res_write.error_message

    res_foreign = backend.dispatch(_make_request(model_ref="codex:gpt-5"))
    assert res_foreign.status is DispatchStatus.POLICY_DENIED
    assert called is False


def test_no_exception_escapes(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OLLAMA_HOST", raising=False)

    def boom_http(*_: Any) -> tuple[int, Any, str]:
        raise RuntimeError("unexpected boom token=secret123")

    def boom_runner(*_: Any) -> tuple[int, str, str]:
        raise OSError("runner boom")

    def boom_which(_: str) -> str | None:
        raise OSError("which boom")

    backend = OllamaBackend(http=boom_http, runner=boom_runner, which=boom_which)

    disc = backend.discover()
    assert disc.installed is False
    assert backend.list_models() == []
    quota = backend.read_quota()
    assert len(quota) == 1 and quota[0].is_known is False

    res = backend.dispatch(_make_request())
    assert res.status is DispatchStatus.UNAVAILABLE
    assert "secret123" not in res.error_message


def test_quantisations_of_one_model_are_one_line(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    tags = {"models": [
        {"name": "qwen3.6:35b", "details": {"family": "qwen3", "parameter_size": "35B"}},
        {"name": "qwen3.6:35b-q8_0", "details": {"family": "qwen3", "parameter_size": "35B"}},
        {"name": "qwen3.6:7b", "details": {"family": "qwen3", "parameter_size": "7B"}},
    ]}
    models = {m.ref: m for m in OllamaBackend(http=lambda m, u, b, t: (200, tags, "")).list_models()}
    assert models["ollama:qwen3.6-35b"].line == models["ollama:qwen3.6-35b-q8_0"].line == "qwen3-6-35b"
    assert models["ollama:qwen3.6-7b"].line == "qwen3-6-7b"


def test_a_slow_model_listing_falls_back_and_only_transport_timeouts_are_timeouts(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OLLAMA_HOST", raising=False)

    def slow_tags(method: str, url: str, body: dict[str, Any] | None, timeout: float) -> tuple[int, Any, str]:
        raise TimeoutError("timed out")

    res = OllamaBackend(http=slow_tags).dispatch(_make_request())
    assert res.status is DispatchStatus.UNAVAILABLE and res.status.falls_back

    def chat_error_mentions_timeout(method: str, url: str, body: dict[str, Any] | None, timeout: float) -> tuple[int, Any, str]:
        if url.endswith("/api/tags"):
            return 200, _sample_tags_payload(), ""
        return 0, None, "connection reset while waiting for the keep-alive timeout setting"

    assert OllamaBackend(http=chat_error_mentions_timeout).dispatch(_make_request()).status is DispatchStatus.UNAVAILABLE


def test_a_success_without_content_is_a_failure(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("OLLAMA_HOST", raising=False)

    def empty_chat(method: str, url: str, body: dict[str, Any] | None, timeout: float) -> tuple[int, Any, str]:
        if url.endswith("/api/tags"):
            return 200, _sample_tags_payload(), ""
        return 200, {"model": "qwen3.6:35b", "message": {"role": "assistant"}, "done": True}, ""

    res = OllamaBackend(http=empty_chat).dispatch(_make_request())
    assert res.status is DispatchStatus.FAILED


def test_the_default_http_client_ignores_proxy_settings(monkeypatch: pytest.MonkeyPatch) -> None:
    import urllib.request

    from agi_maestro.backends import ollama as ollama_backend

    built: list[Any] = []

    class FakeOpener:
        def open(self, req: Any, timeout: float) -> Any:
            raise urllib.error.URLError("refused")

    def fake_build_opener(*handlers: Any) -> FakeOpener:
        built.extend(handlers)
        return FakeOpener()

    monkeypatch.setenv("http_proxy", "http://proxy.example:3128")
    monkeypatch.setattr(urllib.request, "build_opener", fake_build_opener)
    monkeypatch.setattr(urllib.request, "urlopen", lambda *a, **k: pytest.fail("urlopen honours proxies"))
    status, _, _ = ollama_backend._default_http("GET", "http://127.0.0.1:11434/api/version", None, 1.0)
    assert status == 0
    proxy_handlers = [h for h in built if isinstance(h, urllib.request.ProxyHandler)]
    assert proxy_handlers and proxy_handlers[0].proxies == {}

# --- the binary and the tag names (models-b-6, models-b-7) ------------------------------------------------------------

def test_a_binary_only_at_the_default_install_path_is_installed(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """models-b-6: a user-local install is not on PATH, and calling it missing hid the models the server offers."""
    executable = tmp_path / "Programs" / "Ollama" / "ollama.exe"
    executable.parent.mkdir(parents=True)
    executable.write_text("", encoding="utf-8")
    monkeypatch.setattr(paths, "ollama_default_executables", lambda env=None: (executable,))

    backend = OllamaBackend(
        http=lambda *_: (0, None, "connection refused"),
        runner=lambda cmd, timeout: (0, "ollama version is 0.40.3", ""),
        which=lambda name: None,  # not on PATH
    )

    discovery = backend.discover()
    assert discovery.installed is True
    assert discovery.executable == executable
    assert backend.advisor_executable() == executable


def test_a_hub_tag_is_listed_and_dispatched_under_its_own_name(monkeypatch: pytest.MonkeyPatch) -> None:
    """models-b-7: ``hf.co/org/Model-GGUF:Q4`` carries a slash and a colon, so the slug replaced only ``:`` and the tag
    was skipped: it is listed now, and a dispatch sends the tag's own name to the server."""
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    tag = "hf.co/org/Model-GGUF:Q4"
    tags = {"models": [{"name": tag, "details": {"family": "qwen3"}}]}
    bodies: list[dict[str, Any]] = []

    def fake_http(method: str, url: str, body: dict[str, Any] | None, timeout: float) -> tuple[int, Any, str]:
        if url.endswith("/api/tags"):
            return 200, tags, ""
        bodies.append(dict(body or {}))
        return 200, {"message": {"content": "ok"}, "model": (body or {}).get("model")}, ""

    backend = OllamaBackend(http=fake_http, which=lambda _: None)
    models = {model.ref: model for model in backend.list_models()}

    assert models["ollama:hf.co-org-model-gguf-q4"].provider_model_id == tag
    result = backend.dispatch(_make_request(model_ref="ollama:hf.co-org-model-gguf-q4"))
    assert result.status is DispatchStatus.OK
    assert bodies[0]["model"] == tag
    assert result.observed_model == tag
