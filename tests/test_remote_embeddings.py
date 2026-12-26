"""ADR 0021: the optional remote embedding provider — the record, the key, what leaves the machine, the fallback.

Every test here is hermetic. The provider's HTTP call is the module's own seam (``remote_embeddings.default_http``)
or an injected ``http`` callable, and one test drives the real transport against a throw-away server on
``127.0.0.1``; no test reaches a real provider, and no test downloads, installs or starts anything. The local model is
the ``similarity.PROVIDER_FACTORIES`` seam, so the interchangeability and the backup are measured against a fake whose
vectors the test controls.

What is pinned:

- the presets of the ADR's table, and the address rule (``https://`` any host, ``http://`` loopback or private only);
- the record in ``[embeddings.remote]`` of ``config.toml``, written through ``config_edit`` and never holding the key;
- the key file: one per provider, ``0o600``, restricted, and in no answer, log, event, card, decision record or report;
- the request: ``POST <base>/embeddings`` with ``{"model", "input"}`` and ``Authorization: Bearer``, batched;
- what leaves the machine: the redacted text, and nothing at all from a project set to ``never``;
- the daily limit and a failure: the interchangeable local provider, else the deterministic method, with the report
  and the alert naming the cause, and never a failed audit;
- the interchangeability: measured on the 20 calibration texts, recorded, and only at or above 0.99;
- the re-embed: the plan's count and cost, the job's own kind, and the cache keyed by provider and model;
- migration 49: the project switch, the usage table and the interchangeability table.
"""

from __future__ import annotations

import http.client
import json
import math
import threading
from datetime import datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, HTTPServer
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import (
    alerts,
    config_edit,
    embedding_settings,
    gui_decisions,
    paths,
    project_settings,
    remote_embeddings,
    similarity,
    usage,
)
from agi_maestro.db import connect, initialize
from agi_maestro.engine import kinds, reembed
from gui_setup import password_payload

KEY = "sk-test-0123456789abcdefghijklmnop"
OTHER_KEY = "sk-other-9876543210zyxwvutsrqponml"


# --- the seams -------------------------------------------------------------------------------------------------------

class _Http:
    """The provider's HTTP seam: it records every request and answers what the test says.

    ``answer`` is ``(status, data, error)``; ``bodies`` keeps the parsed body and the headers of every call, so a test
    asserts on what really left the machine.
    """

    def __init__(self, *, dimensions: int = 4, status: int = 200, error: str = "",
                 answer: Any = None, fail_after: int | None = None) -> None:
        self.dimensions = dimensions
        self.status = status
        self.error = error
        self.answer = answer
        self.fail_after = fail_after
        self.calls: list[dict[str, Any]] = []

    def __call__(self, url: str, body: dict[str, Any], headers: Any, timeout: float) -> tuple[int, Any, str]:
        self.calls.append({"url": url, "body": json.loads(json.dumps(body)), "headers": dict(headers),
                           "timeout": timeout})
        if self.fail_after is not None and len(self.calls) > self.fail_after:
            return 500, None, "the provider is down"
        if self.status != 200:
            return self.status, None, self.error or f"HTTP {self.status}"
        if self.answer is not None:
            return 200, self.answer, ""
        return 200, {"data": [{"embedding": _vector(text, self.dimensions)} for text in body["input"]]}, ""

    @property
    def texts(self) -> list[str]:
        """Every text the provider was sent, in order."""
        return [text for call in self.calls for text in call["body"]["input"]]


def _vector(text: str, dimensions: int = 4) -> list[float]:
    """A deterministic vector of one text: the same text always gives the same vector."""
    values = [0.0] * dimensions
    for index, character in enumerate(str(text)):
        values[index % dimensions] += (ord(character) % 17) + 1.0
    return values


class _FakeLocal:
    """The local model provider as the tests need it: a name, a model and vectors the test controls."""

    name = "ollama"
    model = "bge-m3:567m@7907646426070047a77226ac3e684fbbe8410524f7b4a74d02837e43f2146bab"
    uses_cache = True
    threshold = similarity.MERGE_THRESHOLD_LOCAL

    def __init__(self, *, scale: float = 1.0, dimensions: int = 4) -> None:
        self.scale = scale
        self.dimensions = dimensions
        self.embedded: list[str] = []

    def embed(self, texts: Any) -> list[list[float]]:
        self.embedded.extend(list(texts))
        return [[value * self.scale for value in _vector(text, self.dimensions)] for text in texts]

    def similarity(self, left: str, right: str) -> float:
        vectors = self.embed([left, right])
        return similarity.cosine_similarity(vectors[0], vectors[1])


class _FakeRemote:
    """A remote provider whose vectors the test controls, so the calibration's threshold is what is measured."""

    def __init__(self, *, scale: float = 1.0, dimensions: int = 4, noise: float = 0.0) -> None:
        self.name = "remote:work"
        self.model = "@cf/baai/bge-m3"
        self.uses_cache = True
        self.threshold = similarity.MERGE_THRESHOLD_LOCAL
        self.scale = scale
        self.dimensions = dimensions
        self.noise = noise

    def embed(self, texts: Any) -> list[list[float]]:
        vectors: list[list[float]] = []
        for index, text in enumerate(texts):
            vector = [value * self.scale for value in _vector(text, self.dimensions)]
            if self.noise:
                # A vector that is not the same model's: the first coordinate moves, the rest stay.
                vector[0] = vector[0] * (1.0 - self.noise) + (index + 1) * self.noise
            vectors.append(vector)
        return vectors

    def similarity(self, left: str, right: str) -> float:
        vectors = self.embed([left, right])
        return similarity.cosine_similarity(vectors[0], vectors[1])


@pytest.fixture()
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A throw-away data directory and configuration file, which the program's own readers use."""
    data = tmp_path / "home"
    data.mkdir(parents=True, exist_ok=True)
    config = tmp_path / "config" / "config.toml"
    config.parent.mkdir(parents=True, exist_ok=True)
    monkeypatch.setenv("AGI_MAESTRO_HOME", str(data))
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))
    return data


@pytest.fixture()
def db(tmp_path: Path) -> Path:
    """A migrated database with one project and one run ready for review."""
    db_path = tmp_path / "home" / "database" / "agi-maestro.db"
    initialize(db_path)
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    (repo / "service.py").write_text("value = int(request.args['n'])\n", encoding="utf-8")
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id)
               VALUES('alpha', 'Alpha', ?, 'p-1')""",
            (str(repo),),
        )
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status) VALUES('RUN-1', 'alpha', 'READY_FOR_REVIEW')"
        )
        conn.execute(
            """INSERT INTO findings(
                   finding_id, project_key, run_id, fingerprint, title, category, check_id, evidence_class,
                   severity, confidence, file_path, line_start, line_end, evidence, impact, recommendation,
                   lifecycle, verification_status, execution_eligible, remediation_safe,
                   evidence_validation_status, last_seen_run_id)
               VALUES('F-1', 'alpha', 'RUN-1', 'fp-1', 'Unbounded integer operation', 'V3', 'BUG-LOGIC', 'E2',
                      'HIGH', 'CONFIRMED', 'service.py', 1, 1, 'x', 'y', 'z', 'OPEN', 'VERIFIED', 1, 1,
                      'PASSED', 'RUN-1')"""
        )
        conn.commit()
    return db_path


def _record(**overrides: Any) -> remote_embeddings.RemoteRecord:
    values = {
        "name": "work",
        "preset": "openai",
        "base_url": "https://api.openai.com/v1",
        "model": "text-embedding-3-small",
        "daily_limit": 2000,
    }
    values.update(overrides)
    return remote_embeddings.RemoteRecord(**values)


# --- 1. the presets and the address (ADR 0021 §2) --------------------------------------------------------------------

def test_the_presets_are_the_adrs_table() -> None:
    table = remote_embeddings.PRESET_TABLE
    assert remote_embeddings.PRESETS == ("cloudflare", "openai", "gemini", "mistral", "custom")
    assert table["cloudflare"].base_url == (
        "https://api.cloudflare.com/client/v4/accounts/<account>/ai/v1"
    )
    assert table["cloudflare"].model == "@cf/baai/bge-m3"
    assert table["openai"].base_url == "https://api.openai.com/v1"
    assert table["openai"].model == "text-embedding-3-small"
    assert table["gemini"].base_url == "https://generativelanguage.googleapis.com/v1beta/openai"
    assert table["gemini"].model == "gemini-embedding-001"
    assert table["mistral"].base_url == "https://api.mistral.ai/v1"
    assert table["mistral"].model == "mistral-embed"
    assert table["custom"].base_url == "" and table["custom"].model == ""
    # The Cloudflare account id is part of the address, and it is a field of the form.
    assert table["cloudflare"].needs_account is True
    assert remote_embeddings.preset_address("cloudflare", "abc123") == (
        "https://api.cloudflare.com/client/v4/accounts/abc123/ai/v1"
    )
    with pytest.raises(remote_embeddings.RemoteEmbeddingError, match="account id"):
        remote_embeddings.preset_address("cloudflare", "")


def test_a_secure_address_is_any_host_and_a_plain_one_is_loopback_only() -> None:
    assert remote_embeddings.validate_address("https://api.example.com/v1/") == "https://api.example.com/v1"
    assert remote_embeddings.validate_address("http://127.0.0.1:8080/v1") == "http://127.0.0.1:8080/v1"
    assert remote_embeddings.validate_address("http://127.5.6.7:9000") == "http://127.5.6.7:9000"
    assert remote_embeddings.validate_address("http://localhost:9000") == "http://localhost:9000"
    assert remote_embeddings.validate_address("http://[::1]:11434/v1") == "http://[::1]:11434/v1"
    for refused in (
        "http://api.example.com/v1",
        # A plain-text key never crosses a network, not even the owner's own: a private address is not loopback.
        "http://192.168.1.10:11434/v1",
        "http://10.0.0.5/v1",
        # The cloud metadata address and the unspecified one are not loopback either.
        "http://169.254.169.254/latest/meta-data",
        "http://0.0.0.0:8080/v1",
        "http://[::]:8080/v1",
        "ftp://api.example.com/v1",
        "https://user:secret@api.example.com/v1",
        "https://api.example.com/v1?token=1",
        "https://api.example.com:99999/v1",
        "https://api.example.com:abc/v1",
        "https://api.example.com/v1\nX-Injected: 1",
        "https://api.example.com/a b",
        "not a url",
        "",
    ):
        with pytest.raises(remote_embeddings.RemoteEmbeddingError):
            remote_embeddings.validate_address(refused)


def test_a_record_is_validated_before_anything_is_written() -> None:
    record = remote_embeddings.build_record(name="Work", preset="openai")
    assert record.name == "work" and record.model == "text-embedding-3-small"
    assert record.daily_limit == remote_embeddings.PRESET_TABLE["openai"].daily_limit
    custom = remote_embeddings.build_record(
        name="mine", preset="custom", base_url="https://emb.example.com/v1", model="my-model", daily_limit=5
    )
    assert custom.base_url == "https://emb.example.com/v1" and custom.daily_limit == 5
    for bad in (
        {"name": "Bad Name", "preset": "openai"},
        {"name": "work", "preset": "nope"},
        {"name": "work", "preset": "custom"},
        {"name": "work", "preset": "openai", "daily_limit": 0},
        {"name": "work", "preset": "openai", "daily_limit": True},
    ):
        with pytest.raises(remote_embeddings.RemoteEmbeddingError):
            remote_embeddings.build_record(**bad)


# --- 2. the record and the key (ADR 0021 §2) -------------------------------------------------------------------------

def test_the_record_lives_in_config_toml_and_never_holds_the_key(home: Path) -> None:
    record = _record()
    written = remote_embeddings.write_record(record)
    assert written == paths.config_path()
    text = paths.config_path().read_text(encoding="utf-8")
    assert "[embeddings.remote]" in text
    for field in ("name", "preset", "base_url", "model", "daily_limit"):
        assert field in text
    assert KEY not in text and "key" not in text.replace("daily_limit", "")
    # The program's own loader reads it back, and the record is what was written.
    assert remote_embeddings.read_record() == record
    assert remote_embeddings.read_record(paths.load_config()) == record
    # Every other line of the file survives the write.
    paths.config_path().write_text("[engine]\nmax_jobs = 3\n", encoding="utf-8")
    remote_embeddings.write_record(record)
    assert "max_jobs = 3" in paths.config_path().read_text(encoding="utf-8")
    assert remote_embeddings.read_record() == record
    # Removing it leaves the rest of the file alone.
    assert remote_embeddings.remove_record() is True
    assert remote_embeddings.read_record() is None
    assert "max_jobs = 3" in paths.config_path().read_text(encoding="utf-8")
    assert remote_embeddings.remove_record() is False


def test_a_record_the_program_refuses_is_never_written(home: Path) -> None:
    paths.config_path().write_text("[engine]\nmax_jobs = 3\n", encoding="utf-8")
    with pytest.raises(config_edit.ConfigEditError):
        config_edit.set_table(
            "embeddings",
            {"remote": {"name": "work", "preset": "openai", "base_url": "http://api.example.com/v1",
                        "model": "m", "daily_limit": 10}},
            validate=remote_embeddings.validate_table,
        )
    assert "embeddings" not in paths.config_path().read_text(encoding="utf-8")


def test_the_key_is_one_owner_only_file_per_provider(home: Path) -> None:
    written = remote_embeddings.write_key(home, "work", KEY)
    path = Path(written["path"])
    assert path == paths.embeddings_key_path(home, "work")
    assert path.parent.name == "secrets" and path.name == "embeddings-work.key"
    assert path.read_text(encoding="utf-8").strip() == KEY
    assert written["restricted"] is True
    assert remote_embeddings.read_key(home, "work") == KEY
    assert remote_embeddings.key_present(home, "work") is True
    # A second provider has its own file, and removing one leaves the other.
    remote_embeddings.write_key(home, "other", OTHER_KEY)
    assert remote_embeddings.read_key(home, "other") == OTHER_KEY
    assert remote_embeddings.remove_key(home, "work") is True
    assert remote_embeddings.read_key(home, "work") is None
    assert remote_embeddings.read_key(home, "other") == OTHER_KEY
    assert remote_embeddings.remove_key(home, "work") is False
    with pytest.raises(remote_embeddings.RemoteEmbeddingError):
        remote_embeddings.write_key(home, "work", "")
    with pytest.raises(remote_embeddings.RemoteEmbeddingError):
        remote_embeddings.write_key(home, "work", "two\nlines")


@pytest.mark.skipif(not hasattr(Path, "stat"), reason="a platform without stat")
def test_the_key_file_is_readable_by_the_owner_only(home: Path) -> None:
    import os
    import stat

    written = remote_embeddings.write_key(home, "work", KEY)
    mode = stat.S_IMODE(os.stat(written["path"]).st_mode)
    if os.name != "nt":  # Windows carries the restriction in the ACL, which `restrict_to_user` sets
        assert mode == 0o600, oct(mode)


# --- 3. the request (ADR 0021 §2) ------------------------------------------------------------------------------------

def test_the_request_is_the_openai_embeddings_call() -> None:
    http = _Http(dimensions=6)
    provider = remote_embeddings.RemoteEmbeddingProvider(_record(), KEY, http=http)
    vectors = provider.embed(["one", "two"])
    assert len(vectors) == 2 and all(len(vector) == 6 for vector in vectors)
    call = http.calls[0]
    assert call["url"] == "https://api.openai.com/v1/embeddings"
    assert call["body"] == {"model": "text-embedding-3-small", "input": ["one", "two"]}
    assert call["headers"]["Authorization"] == f"Bearer {KEY}"
    assert provider.name == "remote:work" and provider.model == "text-embedding-3-small"
    assert provider.uses_cache is True
    assert provider.last_error == ""


def test_the_texts_are_sent_in_batches() -> None:
    http = _Http()
    provider = remote_embeddings.RemoteEmbeddingProvider(_record(), KEY, http=http, batch_size=2)
    provider.embed(["a", "b", "c", "d", "e"])
    assert [len(call["body"]["input"]) for call in http.calls] == [2, 2, 1]
    assert http.texts == ["a", "b", "c", "d", "e"]


def test_a_provider_that_fails_answers_an_empty_vector_and_records_the_reason() -> None:
    http = _Http(status=503, error="the provider is down")
    provider = remote_embeddings.RemoteEmbeddingProvider(_record(), KEY, http=http)
    assert provider.embed(["one"]) == [[]]
    assert "the provider is down" in provider.last_error
    # A body that is not the OpenAI shape is a failure too, never a vector.
    for answer in ({"data": []}, {"data": [{"embedding": [1.0, float("nan")]}]}, {"nope": 1}):
        broken = remote_embeddings.RemoteEmbeddingProvider(_record(), KEY, http=_Http(answer=answer))
        assert broken.embed(["one"]) == [[]]
        assert broken.last_error


def test_the_real_transport_speaks_to_a_local_server_and_nothing_else() -> None:
    """The module's own HTTP call, against a throw-away server on 127.0.0.1: no real provider is reached."""
    seen: list[dict[str, Any]] = []

    class _Handler(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - the stdlib's name
            length = int(self.headers.get("Content-Length") or 0)
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            seen.append({"path": self.path, "body": body,
                         "authorization": self.headers.get("Authorization")})
            payload = json.dumps({"data": [{"embedding": [1.0, 2.0, 3.0]} for _ in body["input"]]}).encode()
            self.send_response(200)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def log_message(self, *args: Any) -> None:
            return

    server = HTTPServer(("127.0.0.1", 0), _Handler)
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    thread.start()
    try:
        record = _record(base_url=f"http://127.0.0.1:{server.server_port}/v1")
        provider = remote_embeddings.RemoteEmbeddingProvider(record, KEY)
        vectors = provider.embed(["hello"])
        assert vectors == [[1.0, 2.0, 3.0]]
        assert seen[0]["path"] == "/v1/embeddings"
        assert seen[0]["body"] == {"model": "text-embedding-3-small", "input": ["hello"]}
        assert seen[0]["authorization"] == f"Bearer {KEY}"
    finally:
        server.shutdown()
        server.server_close()
        thread.join(timeout=10)


# --- 4. what leaves the machine (ADR 0021 §3) ------------------------------------------------------------------------

def test_the_text_sent_is_redacted_of_the_machine_and_its_owner(home: Path, db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(remote_embeddings, "_user_name", lambda: "someowner")
    repo = home.parent / "repo"
    (repo / "service.py").write_text(
        "value = int(request.args['n'])\n# see /home/someowner/notes.txt and C:\\Users\\someowner\\secret.txt\n",
        encoding="utf-8",
    )
    finding = {
        "title": "Unbounded integer operation",
        "check_id": "BUG-LOGIC",
        "file_path": "service.py",
        "line_start": 1,
        "line_end": 2,
    }
    text = remote_embeddings.outbound_text(finding, repo, home=home)
    assert "Unbounded integer operation" in text and "BUG-LOGIC" in text
    assert str(repo) not in text and str(home) not in text
    assert "/home/someowner" not in text and "C:\\Users\\someowner" not in text
    assert "<REPO>" in text or "<PATH>" in text
    # A SEC-SECRETS finding's snippet is never read, so its value never reaches a vector.
    secret = dict(finding, check_id="SEC-SECRETS")
    assert "value = int" not in remote_embeddings.outbound_text(secret, repo, home=home)


def test_a_never_project_sends_nothing(home: Path, db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    remote_embeddings.write_record(_record())
    remote_embeddings.write_key(home, "work", KEY)
    http = _Http()
    monkeypatch.setattr(remote_embeddings, "default_http", http)
    local = _FakeLocal()
    monkeypatch.setitem(similarity.PROVIDER_FACTORIES, "local", lambda conn: local)
    with connect(db) as conn:
        embedding_settings.write_choice(conn, "remote")
        project_settings.set_settings(conn, "alpha", embeddings_remote="never")
        conn.commit()
        provider, notice = embedding_settings.provider_for_project(conn, "alpha")
        assert provider.name == "ollama"
        assert notice == embedding_settings.REMOTE_REFUSED_NOTICE
        # The project's own setting is what refuses it, and the other project's run still uses the provider.
        assert project_settings.get_settings(conn, "alpha")["embeddings_remote"] == "never"
        assert embedding_settings.project_refuses_remote(conn, "alpha") is True
        assert embedding_settings.project_refuses_remote(conn, "unknown") is False
    assert http.calls == []


def test_an_allowed_project_uses_the_remote_provider(home: Path, db: Path,
                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    remote_embeddings.write_record(_record())
    remote_embeddings.write_key(home, "work", KEY)
    http = _Http()
    monkeypatch.setattr(remote_embeddings, "default_http", http)
    with connect(db) as conn:
        embedding_settings.write_choice(conn, "remote")
        conn.commit()
        provider, notice = embedding_settings.provider_for_project(conn, "alpha")
        assert provider.name == "remote:work" and notice == ""
        assert provider.embed(["one"]) != [[]]
    assert http.calls and http.calls[0]["url"] == "https://api.openai.com/v1/embeddings"


def test_a_caller_with_its_own_data_directory_reads_the_key_from_there(tmp_path: Path, db: Path,
                                                                     monkeypatch: pytest.MonkeyPatch) -> None:
    """ADR 0021 §2, §3: the key lives in the data directory the caller runs with, not always the platform's.

    An Engine job finalizes a run with its own ``app_home``; ``paths.app_home()`` is another directory there. The
    provider guarded for a project has to read the key file from the directory the caller passed, exactly as
    ``provider_for_conn`` already does, or it falls back with "the key file is missing" while the key is right there.
    """
    remote_embeddings.write_record(_record())
    elsewhere = tmp_path / "job-home"
    elsewhere.mkdir(parents=True, exist_ok=True)
    remote_embeddings.write_key(elsewhere, "work", KEY)
    http = _Http()
    monkeypatch.setattr(remote_embeddings, "default_http", http)
    with connect(db) as conn:
        embedding_settings.write_choice(conn, "remote")
        conn.commit()
        # The platform's default directory (the `home` fixture) has no key: the provider cannot serve from it.
        without_home, reason = embedding_settings.provider_for_project(conn, "alpha")
        assert without_home.name != "remote:work"
        assert reason == remote_embeddings.KEY_MISSING_REASON
        # The caller's own directory is where the key is, so the provider serves from there.
        provider, notice = embedding_settings.provider_for_project(conn, "alpha", home=elsewhere)
        assert provider.name == "remote:work"
        assert notice == ""
        assert provider.embed(["one"]) != [[]]
    assert http.calls and http.calls[0]["url"] == "https://api.openai.com/v1/embeddings"


# --- 5. the limit and the failure (ADR 0021 §5) ----------------------------------------------------------------------

def test_the_daily_limit_is_counted_and_falls_back(home: Path, db: Path,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    remote_embeddings.write_record(_record(daily_limit=2))
    remote_embeddings.write_key(home, "work", KEY)
    http = _Http()
    monkeypatch.setattr(remote_embeddings, "default_http", http)
    with connect(db) as conn:
        embedding_settings.write_choice(conn, "remote")
        conn.commit()
        raw = remote_embeddings.RemoteEmbeddingProvider(_record(daily_limit=2), KEY, conn=conn, http=http)
        assert raw.embed(["one"]) != [[]]
        assert remote_embeddings.requests_today(conn, "work") == 1
        assert raw.embed(["two"]) != [[]]
        assert remote_embeddings.requests_today(conn, "work") == 2
        # The limit is reached: the next call sends nothing, and the provider says why.
        assert raw.embed(["three"]) == [[]]
        assert raw.last_error == remote_embeddings.LIMIT_REACHED_REASON
        assert len(http.calls) == 2
        # A new selection falls back before it sends anything, and the notice names the cause.
        fallback, reason = embedding_settings.provider_for_project(conn, "alpha")
        assert fallback.name == "deterministic"
        assert reason == remote_embeddings.LIMIT_REACHED_REASON
        # The wrapper falls back too, so a run that already holds the provider still matches.
        wrapper, _notice = remote_embeddings.provider_for_choice(conn)
        assert wrapper.name == "deterministic"
    assert len(http.calls) == 2


def test_a_failure_falls_back_to_the_interchangeable_local_provider(home: Path, db: Path,
                                                                    monkeypatch: pytest.MonkeyPatch) -> None:
    remote_embeddings.write_record(_record(model="@cf/baai/bge-m3"))
    remote_embeddings.write_key(home, "work", KEY)
    http = _Http(fail_after=0)
    monkeypatch.setattr(remote_embeddings, "default_http", http)
    local = _FakeLocal()
    monkeypatch.setitem(similarity.PROVIDER_FACTORIES, "local", lambda conn: local)
    with connect(db) as conn:
        embedding_settings.write_choice(conn, "remote")
        conn.commit()
        # The two are measured interchangeable, so the local one backs the remote one up.
        remote = remote_embeddings.RemoteEmbeddingProvider(
            _record(model="@cf/baai/bge-m3"), KEY, conn=conn, http=http
        )
        measurement = remote_embeddings.measure_interchangeability(local, _FakeRemote())
        assert measurement["interchangeable"] is True
        remote_embeddings.record_interchangeability(conn, measurement)
        conn.commit()
        provider, notice = embedding_settings.provider_for_project(conn, "alpha")
        assert provider.name == "remote:work" and notice == ""
        vectors = provider.embed(["one"])
        assert vectors and vectors[0], "the local provider served the text"
        assert provider.serving == "ollama"
        assert "the provider is down" in provider.fallback_reason
        # The failure is recorded, so the alert names it.
        row = conn.execute(
            "SELECT failures, last_error FROM embedding_remote_usage WHERE provider='work'"
        ).fetchone()
        assert int(row["failures"]) == 1 and "the provider is down" in str(row["last_error"])
        # The local provider shares the cache key family, so the vector is stored under the remote's key.
        assert similarity.get_cached_vector(conn, provider, "one") is None
        vectors = similarity.embed_with_cache(conn, provider, ["one"])
        assert vectors and vectors[0]
        assert similarity.get_cached_vector(conn, provider, "one") is not None


def test_a_failure_without_an_interchangeable_provider_uses_the_deterministic_method(
    home: Path, db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    remote_embeddings.write_record(_record())
    remote_embeddings.write_key(home, "work", KEY)
    http = _Http(fail_after=0)
    monkeypatch.setattr(remote_embeddings, "default_http", http)
    local = _FakeLocal()
    monkeypatch.setitem(similarity.PROVIDER_FACTORIES, "local", lambda conn: local)
    with connect(db) as conn:
        embedding_settings.write_choice(conn, "remote")
        conn.commit()
        # Measured, and not interchangeable: the local model is a different model, so there is no backup.
        measurement = remote_embeddings.measure_interchangeability(local, _FakeRemote(noise=0.9))
        assert measurement["interchangeable"] is False
        remote_embeddings.record_interchangeability(conn, measurement)
        conn.commit()
        provider, notice = embedding_settings.provider_for_project(conn, "alpha")
        assert provider.name == "remote:work"
        vectors = provider.embed(["one"])
        assert vectors and vectors[0], "the deterministic method served the text"
        assert provider.serving == "deterministic"
        # The deterministic vectors are not stored under the remote's key: they are another model's.
        assert similarity.get_cached_vector(conn, provider, "one") is None


def test_a_remote_failure_never_fails_an_audit(home: Path, db: Path,
                                               monkeypatch: pytest.MonkeyPatch) -> None:
    remote_embeddings.write_record(_record())
    remote_embeddings.write_key(home, "work", KEY)
    monkeypatch.setattr(remote_embeddings, "default_http", _Http(status=500, error="boom"))
    with connect(db) as conn:
        embedding_settings.write_choice(conn, "remote")
        conn.commit()
        provider, _notice = embedding_settings.provider_for_project(conn, "alpha")
        # The merge machinery's own path: a similarity, never an exception.
        score = similarity.similarity_with_cache(conn, provider, "one", "two")
        assert isinstance(score, float) and 0.0 <= score <= 1.0


# --- 6. the interchangeability (ADR 0021 §4) -------------------------------------------------------------------------

def test_the_interchangeability_is_measured_on_the_calibration_set() -> None:
    assert len(remote_embeddings.CALIBRATION_TEXTS) == 20
    assert len(set(remote_embeddings.CALIBRATION_TEXTS)) == 20
    same = remote_embeddings.measure_interchangeability(_FakeLocal(), _FakeRemote())
    assert same["samples"] == 20 and same["pairs"] == 20
    assert same["min_cosine"] >= 0.99 and same["interchangeable"] is True
    # A model whose vectors are not the same model's is not interchangeable, whatever its name says.
    other = remote_embeddings.measure_interchangeability(_FakeLocal(), _FakeRemote(noise=0.9))
    assert other["min_cosine"] < 0.99 and other["interchangeable"] is False
    # A provider that could not embed a text is never interchangeable.
    class _Broken(_FakeRemote):
        def embed(self, texts: Any) -> list[list[float]]:
            return [[] for _ in texts]

    broken = remote_embeddings.measure_interchangeability(_FakeLocal(), _Broken())
    assert broken["interchangeable"] is False and broken["min_cosine"] == 0.0


def test_the_measurement_is_recorded_and_read_back(db: Path) -> None:
    measurement = remote_embeddings.measure_interchangeability(_FakeLocal(), _FakeRemote())
    with connect(db) as conn:
        # The local side is the model the consent path recorded: without one, no measurement is this machine's.
        assert remote_embeddings.recorded_interchangeable(conn, _record(model="@cf/baai/bge-m3")) is False
        embedding_settings.write_model_ref(conn, _FakeLocal.model)
        assert remote_embeddings.interchangeable(conn, _FakeLocal(), _FakeRemote()) is False
        remote_embeddings.record_interchangeability(conn, measurement)
        conn.commit()
        assert remote_embeddings.interchangeable(conn, _FakeLocal(), _FakeRemote()) is True
        assert remote_embeddings.recorded_interchangeable(conn, _record(model="@cf/baai/bge-m3")) is True
        assert remote_embeddings.recorded_interchangeable(conn, _record(model="other")) is False
        # A measurement against another local model is not this machine's backup.
        embedding_settings.write_model_ref(conn, "another-model:1m@deadbeef")
        assert remote_embeddings.recorded_interchangeable(conn, _record(model="@cf/baai/bge-m3")) is False
        embedding_settings.write_model_ref(conn, _FakeLocal.model)
        # A second measurement replaces the first, so a model that moved is never trusted from an old row.
        worse = remote_embeddings.measure_interchangeability(_FakeLocal(), _FakeRemote(noise=0.9))
        remote_embeddings.record_interchangeability(conn, worse)
        conn.commit()
        assert remote_embeddings.interchangeable(conn, _FakeLocal(), _FakeRemote()) is False
        # Forgetting the provider's measurements leaves nothing to trust, whatever the old rows said.
        assert remote_embeddings.forget_interchangeability(conn, "work") == 1
        conn.commit()
        assert remote_embeddings.recorded_interchangeable(conn, _record(model="@cf/baai/bge-m3")) is False


def test_the_model_family_is_the_last_segment_without_a_tag() -> None:
    assert remote_embeddings.model_family("@cf/baai/bge-m3") == "bge-m3"
    assert remote_embeddings.model_family("bge-m3:567m") == "bge-m3"
    assert remote_embeddings.model_family("text-embedding-3-small") == "text-embedding-3-small"
    assert remote_embeddings.same_family("@cf/baai/bge-m3", "bge-m3:567m") is True
    assert remote_embeddings.same_family("text-embedding-3-small", "bge-m3:567m") is False


# --- 7. the re-embed (ADR 0021 §4) -----------------------------------------------------------------------------------

def test_the_reembed_plan_counts_the_open_and_recent_runs(db: Path) -> None:
    with connect(db) as conn:
        plan = remote_embeddings.reembed_plan(conn, _FakeRemote())
        assert plan["findings"] == 1 and plan["texts"] == 1 and plan["requests"] == 1
        assert plan["provider"] == "remote:work"
        # A run decided long ago is not re-embedded.
        conn.execute("UPDATE audit_runs SET status='COMPLETED', finished_at=datetime('now', '-90 days')")
        conn.commit()
        assert remote_embeddings.reembed_plan(conn, _FakeRemote())["findings"] == 0


def test_the_reembed_fills_the_cache_under_the_providers_key(db: Path) -> None:
    with connect(db) as conn:
        provider = remote_embeddings.RemoteEmbeddingProvider(_record(), KEY, conn=conn, http=_Http())
        result = remote_embeddings.reembed(conn, provider)
        conn.commit()
        assert result["findings"] == 1 and result["texts"] == 1 and result["embedded"] == 1
        assert result["failed"] == 0
        row = conn.execute("SELECT provider, model FROM embedding_cache").fetchone()
        assert row["provider"] == "remote:work" and row["model"] == "text-embedding-3-small"


def test_the_reembed_job_runs_the_plan_and_reports_it(db: Path, home: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    remote_embeddings.write_record(_record())
    remote_embeddings.write_key(home, "work", KEY)
    monkeypatch.setattr(remote_embeddings, "default_http", _Http())
    with connect(db) as conn:
        embedding_settings.write_choice(conn, "remote")
        conn.commit()
    job = {"job_id": "JOB-1", "kind": reembed.EMBEDDINGS_REEMBED_KIND, "payload_json": "{}"}
    ctx = kinds.JobContext(job=job, db_path=db, app_home=home)
    result = reembed.embeddings_reembed_handler(ctx)
    assert result.outcome == kinds.OUTCOME_SUCCEEDED
    assert result.result["status"] == "REEMBEDDED"
    assert result.result["provider"] == "remote:work" and result.result["embedded"] == 1
    assert reembed.EMBEDDINGS_REEMBED_KIND in kinds.kinds()


def test_the_reembed_job_refuses_a_choice_that_is_not_a_model(db: Path, home: Path) -> None:
    with connect(db) as conn:
        embedding_settings.write_choice(conn, "deterministic")
        conn.commit()
    job = {"job_id": "JOB-2", "kind": reembed.EMBEDDINGS_REEMBED_KIND, "payload_json": "{}"}
    result = reembed.embeddings_reembed_handler(kinds.JobContext(job=job, db_path=db, app_home=home))
    assert result.outcome == kinds.OUTCOME_FAILED
    assert "deterministic" in str(result.error)


# --- 8. the families (ADR 0021 §2) -----------------------------------------------------------------------------------

def _preview(db: Path, family: str, payload: Any, home: Path) -> dict[str, Any]:
    return gui_decisions.preview(db, family, payload, home=home)


def _commit(db: Path, family: str, payload: Any, home: Path, plan: Any = None) -> dict[str, Any]:
    """Commit one family with the Engine's start replaced by a recorder: no test starts an Engine."""
    return gui_decisions.commit(
        db,
        family,
        payload,
        app_home=home,
        plan=plan,
        ensure=lambda *args, **kwargs: {"pid": 0, "started": False},
    )


def test_the_provider_set_preview_probes_and_stores_nothing(db: Path, home: Path,
                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    http = _Http(dimensions=8)
    monkeypatch.setattr(remote_embeddings, "default_http", http)
    body = _preview(
        db,
        "embeddings.provider_set",
        {"name": "work", "preset": "openai", "key": KEY},
        home,
    )
    assert body["class"] == "offmachine" and body["critical"] is True
    assert "remote:work" in body["title"]
    detail = " ".join(item["detail"] for item in body["items"])
    assert "8 dimensions" in detail
    assert "text(s)" in detail and "request(s)" in detail
    # The probe's time is a measurement of the moment, not a fact of the decision: it is a warning, which the preview
    # token does not hash, so a commit a moment later is not refused as a changed state.
    assert any("ms" in warning for warning in body["warnings"])
    assert not any("ms" in item["detail"] for item in body["items"])
    assert any("leaves this machine" in warning for warning in body["warnings"])
    # Nothing is stored: no record, no key file, no usage row, no cache row.
    assert remote_embeddings.read_record() is None
    assert remote_embeddings.read_key(home, "work") is None
    with connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM embedding_remote_usage").fetchone()[0] == 0
        assert conn.execute("SELECT COUNT(*) FROM embedding_cache").fetchone()[0] == 0
    # The probe sent the two fixed texts, and the key travelled in the header only.
    assert http.texts == list(remote_embeddings.PROBE_TEXTS)
    assert KEY not in json.dumps(body)


def test_the_provider_set_commit_writes_the_key_the_record_and_the_choice(
    db: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(remote_embeddings, "default_http", _Http())
    payload = {"name": "work", "preset": "openai", "key": KEY}
    body = _preview(db, "embeddings.provider_set", payload, home)
    result = _commit(db, "embeddings.provider_set", payload, home, plan=None)
    assert result["status"] == "SET" and result["provider"] == "remote:work"
    assert result["host"] == "api.openai.com"
    assert Path(result["key_path"]) == paths.embeddings_key_path(home, "work")
    assert remote_embeddings.read_key(home, "work") == KEY
    assert remote_embeddings.read_record() == _record()
    with connect(db) as conn:
        assert embedding_settings.read_choice(conn) == "remote"
    # The re-embed job is queued, and its id is in the answer.
    assert result["reembed"]["queued"] is True
    assert result["reembed"]["job_id"]
    assert KEY not in json.dumps(result)
    assert body["preview_token"]


def test_the_provider_set_preview_refuses_a_provider_that_does_not_answer(
    db: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(remote_embeddings, "default_http", _Http(status=401, error="invalid key"))
    with pytest.raises(gui_decisions.DecisionError, match="probe texts"):
        _preview(db, "embeddings.provider_set", {"name": "work", "preset": "openai", "key": KEY}, home)
    assert remote_embeddings.read_record() is None


def test_the_provider_set_payload_is_validated(db: Path, home: Path) -> None:
    for payload in (
        {"name": "work", "preset": "openai"},
        {"name": "work", "preset": "nope", "key": KEY},
        {"name": "work", "preset": "openai", "key": KEY, "nope": 1},
        {"name": "work", "preset": "custom", "key": KEY},
    ):
        with pytest.raises(gui_decisions.DecisionError):
            gui_decisions.validate("embeddings.provider_set", payload, db, home=home)


def test_the_provider_remove_family_deletes_the_key_and_the_record(db: Path, home: Path,
                                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(remote_embeddings, "default_http", _Http())
    payload = {"name": "work", "preset": "openai", "key": KEY}
    _commit(db, "embeddings.provider_set", payload, home)
    body = _preview(db, "embeddings.provider_remove", {}, home)
    assert body["class"] == "offmachine"
    assert any("deleted" in item["detail"] for item in body["items"])
    result = _commit(db, "embeddings.provider_remove", {}, home)
    assert result["status"] == "REMOVED" and result["key_removed"] is True
    assert result["record_removed"] is True
    assert remote_embeddings.read_key(home, "work") is None
    assert remote_embeddings.read_record() is None
    with connect(db) as conn:
        assert embedding_settings.read_choice(conn) == "local"
    with pytest.raises(gui_decisions.DecisionError, match="nothing to remove"):
        _preview(db, "embeddings.provider_remove", {}, home)


def test_the_provider_set_family_is_a_secret_family_and_is_never_proposed() -> None:
    assert "embeddings.provider_set" in gui_decisions.SECRET_FAMILIES
    assert "embeddings.provider_set" in gui_decisions.OFFMACHINE_FAMILIES
    assert "embeddings.provider_remove" in gui_decisions.OFFMACHINE_FAMILIES
    assert "embeddings.provider_set" in gui_decisions.ALL_FAMILIES
    assert "embeddings.provider_remove" in gui_decisions.ALL_FAMILIES
    assert gui_decisions.OPERATION_LABELS["embeddings.provider_set"]
    assert gui_decisions.OPERATION_LABELS["embeddings.provider_remove"]


def test_embeddings_set_gains_remote_only_when_a_provider_is_configured(
    db: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    with pytest.raises(gui_decisions.DecisionError, match="No remote embedding provider"):
        _preview(db, "embeddings.set", {"provider": "remote"}, home)
    monkeypatch.setattr(remote_embeddings, "default_http", _Http())
    _commit(db, "embeddings.provider_set", {"name": "work", "preset": "openai", "key": KEY}, home)
    with connect(db) as conn:
        embedding_settings.write_choice(conn, "local")
        conn.commit()
    body = _preview(db, "embeddings.set", {"provider": "remote"}, home)
    assert body["class"] == "offmachine"
    assert any("remote:work" in item["label"] for item in body["items"])
    result = _commit(db, "embeddings.set", {"provider": "remote"}, home)
    assert result["status"] == "SET" and result["provider"] == "remote:work"
    with connect(db) as conn:
        assert embedding_settings.read_choice(conn) == "remote"
    # A model is refused for `remote`: the provider's record names it.
    with pytest.raises(gui_decisions.DecisionError):
        gui_decisions.validate("embeddings.set", {"provider": "remote", "model": "x:1"}, db, home=home)


def test_the_key_never_appears_in_any_answer_of_a_preview_and_commit_flow(
    db: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(remote_embeddings, "default_http", _Http())
    answers: list[Any] = []
    payload = {"name": "work", "preset": "openai", "key": KEY}
    answers.append(_preview(db, "embeddings.provider_set", payload, home))
    answers.append(_commit(db, "embeddings.provider_set", payload, home))
    answers.append(_preview(db, "embeddings.set", {"provider": "remote"}, home))
    answers.append(_commit(db, "embeddings.set", {"provider": "remote"}, home))
    with connect(db) as conn:
        answers.append(embedding_settings.choice_document(conn))
        answers.append(usage.build_usage(db, config={}))
        answers.append(alerts.collect(db, home, {}, now=datetime.now(timezone.utc)))
        answers.append([dict(row) for row in conn.execute("SELECT * FROM audit_events").fetchall()])
        answers.append([dict(row) for row in conn.execute("SELECT * FROM engine_jobs").fetchall()])
        answers.append([dict(row) for row in conn.execute("SELECT * FROM decision_proposals").fetchall()])
        answers.append([dict(row) for row in conn.execute("SELECT * FROM embedding_cache").fetchall()])
    answers.append(paths.config_path().read_text(encoding="utf-8"))
    answers.append(paths.events_log(home).read_text(encoding="utf-8")
                   if paths.events_log(home).is_file() else "")
    for answer in answers:
        assert KEY not in json.dumps(answer, default=str)
    # The key file is the one place it lives, and it is the owner's own.
    assert remote_embeddings.read_key(home, "work") == KEY


# --- 9. the usage and the alert (ADR 0021 §5) ------------------------------------------------------------------------

def test_the_usage_document_counts_the_remote_requests(db: Path, home: Path,
                                                       monkeypatch: pytest.MonkeyPatch) -> None:
    remote_embeddings.write_record(_record(daily_limit=10))
    remote_embeddings.write_key(home, "work", KEY)
    monkeypatch.setattr(remote_embeddings, "default_http", _Http())
    with connect(db) as conn:
        provider = remote_embeddings.RemoteEmbeddingProvider(_record(daily_limit=10), KEY, conn=conn, http=_Http())
        provider.embed(["one", "two"])
        conn.commit()
    document = usage.build_usage(db)
    entries = document["remote_embeddings"]
    assert len(entries) == 1
    assert entries[0]["provider"] == "remote:work" and entries[0]["requests"] == 1
    assert entries[0]["daily_limit"] == 10
    assert KEY not in json.dumps(document)


def test_the_alert_names_the_failure_and_the_limit(db: Path, home: Path,
                                                   monkeypatch: pytest.MonkeyPatch) -> None:
    remote_embeddings.write_record(_record(daily_limit=5))
    remote_embeddings.write_key(home, "work", KEY)
    monkeypatch.setattr(remote_embeddings, "default_http", _Http(status=500, error="the provider is down"))
    with connect(db) as conn:
        provider = remote_embeddings.RemoteEmbeddingProvider(_record(daily_limit=5), KEY, conn=conn,
                                                             http=_Http(status=500, error="the provider is down"))
        provider.embed(["one"])
        conn.commit()
    document = alerts.collect(db, home, now=datetime.now(timezone.utc))
    found = [alert for alert in document["alerts"] if alert["code"] == "embedding_remote_failed"]
    assert len(found) == 1
    assert found[0]["subject"]["kind"] == "provider" and found[0]["subject"]["id"] == "work"
    assert "failed" in found[0]["title"]
    assert "the provider is down" in found[0]["detail"]
    assert found[0]["remedy"]["screen"] == "/ui/settings"
    assert KEY not in json.dumps(document)
    # The limit is the second cause, and it is named as itself.
    with connect(db) as conn:
        conn.execute("UPDATE embedding_remote_usage SET requests=5, failures=0, last_error=NULL")
        conn.commit()
    document = alerts.collect(db, home, now=datetime.now(timezone.utc))
    found = [alert for alert in document["alerts"] if alert["code"] == "embedding_remote_failed"]
    assert len(found) == 1 and "daily limit" in found[0]["title"]


# --- 10. migration 49 ------------------------------------------------------------------------------------------------

def test_migration_49_adds_the_project_switch_and_the_two_tables(db: Path) -> None:
    with connect(db) as conn:
        columns = {row["name"]: row for row in conn.execute("PRAGMA table_info(projects)").fetchall()}
        assert "embeddings_remote" in columns
        assert "allowed" in str(columns["embeddings_remote"]["dflt_value"])
        assert conn.execute("SELECT embeddings_remote FROM projects").fetchone()[0] == "allowed"
        tables = {row[0] for row in conn.execute(
            "SELECT name FROM sqlite_master WHERE type='table'"
        ).fetchall()}
        assert "embedding_remote_usage" in tables
        assert "embedding_interchangeability" in tables
        # Migration 49 is applied; a later migration may have raised the version further.
        assert conn.execute("PRAGMA user_version").fetchone()[0] >= 49
        # The switch is a project setting, validated like every other one.
        assert project_settings.get_settings(conn, "alpha")["embeddings_remote"] == "allowed"
        project_settings.set_settings(conn, "alpha", embeddings_remote="never")
        conn.commit()
        assert project_settings.get_settings(conn, "alpha")["embeddings_remote"] == "never"
        with pytest.raises(ValueError, match="embeddings_remote"):
            project_settings.validate_changes({"embeddings_remote": "sometimes"})


def test_the_choice_reads_remote_and_an_unknown_value_reads_as_unanswered(db: Path) -> None:
    with connect(db) as conn:
        embedding_settings.write_choice(conn, "remote")
        conn.commit()
        assert embedding_settings.read_choice(conn) == "remote"
        conn.execute("UPDATE app_settings SET setting_value='nope' WHERE setting_key='embedding_provider'")
        conn.commit()
        assert embedding_settings.read_choice(conn) is None


# --- 11. the request body carries the redacted text, and the GUI offers the form --------------------------------

def test_the_request_body_carries_the_redacted_text_and_never_the_machine(home: Path, db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(remote_embeddings, "_user_name", lambda: "someowner")
    repo = home.parent / "repo"
    (repo / "service.py").write_text(
        "value = int(request.args['n'])\n# /home/someowner/notes.txt\n", encoding="utf-8"
    )
    finding = {
        "title": "Unbounded integer operation",
        "check_id": "BUG-LOGIC",
        "file_path": "service.py",
        "line_start": 1,
        "line_end": 2,
    }
    text = remote_embeddings.outbound_text(finding, repo, home=home)
    http = _Http()
    provider = remote_embeddings.RemoteEmbeddingProvider(_record(), KEY, http=http)
    provider.embed([text])
    sent = http.calls[0]["body"]["input"][0]
    assert "Unbounded integer operation" in sent and "BUG-LOGIC" in sent
    assert str(repo) not in sent and str(home) not in sent and "/home/someowner" not in sent
    assert KEY not in json.dumps(http.calls[0]["body"])


def test_the_gui_offers_the_provider_form_the_warning_and_the_switch() -> None:
    ui = paths.package_root() / "ui"
    settings = (ui / "screens" / "settings.js").read_text(encoding="utf-8")
    project = (ui / "screens" / "project-detail.js").read_text(encoding="utf-8")
    integrations = (ui / "models" / "integrations.js").read_text(encoding="utf-8")
    decisions = (ui / "models" / "decisions.js").read_text(encoding="utf-8")
    # The form: the preset, the account id, the address, the model, the key as a password field and the limit.
    for marker in (
        "EMBEDDING_PRESETS",
        "EMBEDDING_PRESET_ACCOUNT",
        "EMBEDDING_PRESET_CUSTOM",
        "settings.embeddingsAddKeyLabel",
        "settings.embeddingsAddLimitLabel",
        "settings.embeddingsRemoteWarning",
        "settings.embeddingsRemoveButton",
        "settings.embeddingsAddProbeNote",
    ):
        assert marker in settings, marker
    assert 'keyInput.type = "password"' in settings
    # The key is cleared before the preview opens, so nothing in the page keeps it.
    assert "keyInput.value = \"\";" in settings
    # The choice offers `remote` only when a provider is configured.
    assert 'if (prov === "remote" && !embRemote.configured)' in settings
    # The project's switch.
    assert "projectDetail.settingEmbeddingsRemote" in project
    assert "agm-project-embeddings-remote" in project
    # The model and the payload builders.
    assert 'EMBEDDING_PROVIDERS = Object.freeze(["deterministic", "local", "remote"])' in integrations
    assert "mapEmbeddingsRemote" in integrations
    assert 'EMBEDDINGS_PROVIDER_SET: "embeddings.provider_set"' in decisions
    assert 'EMBEDDINGS_PROVIDER_REMOVE: "embeddings.provider_remove"' in decisions
    assert "buildEmbeddingsProviderSetPayload" in decisions
    # Both catalogs carry every string, in the same order and with the same placeholders.
    en = json.loads((ui / "i18n" / "en.json").read_text(encoding="utf-8"))
    tr = json.loads((ui / "i18n" / "tr.json").read_text(encoding="utf-8"))
    assert set(en) == set(tr)
    for key in (
        "settings.embeddingsProviderRemote",
        "settings.embeddingsAddHeading",
        "settings.embeddingsAddKeyLabel",
        "settings.embeddingsPreset.cloudflare",
        "settings.embeddingsPreset.custom",
        "settings.embeddingsRemoteWarning",
        "decisions.family.embeddingsProviderSet",
        "decisions.family.embeddingsProviderRemove",
        "projectDetail.settingEmbeddingsRemote",
        "projectDetail.settingsGroupEmbeddings",
    ):
        assert en[key].strip() and tr[key].strip(), key
        assert "://" not in en[key] and "://" not in tr[key], key


def test_the_terminal_selects_and_removes_the_provider_without_showing_the_key(
    home: Path, db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    from agi_maestro import cli
    from agi_maestro.engine import runner

    monkeypatch.setattr(remote_embeddings, "default_http", _Http())
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "JSON_MODE", True)
    monkeypatch.setattr(cli, "_require_human_terminal", lambda verb: None)
    monkeypatch.setattr(cli, "_require_typed_confirmation", lambda expected, question: "tester")
    monkeypatch.setattr(cli, "_progress", lambda message: None)
    # The re-embed job is queued and the Engine's start is the runner's own seam: no test starts one.
    monkeypatch.setattr(runner, "ensure_engine", lambda *args, **kwargs: {"pid": 0, "started": False})
    # The key is never an argument: it comes from the environment, or from stdin without echo (ADR 0021 §2).
    monkeypatch.setenv(cli.EMBEDDINGS_KEY_ENV, KEY)
    printed: list[Any] = []
    monkeypatch.setattr(cli, "_print_json", lambda document: printed.append(document))
    # `embeddings provider add` writes the key, the record and the choice.
    args = type(
        "Args",
        (),
        {
            "embeddings_command": "provider",
            "provider_command": "add",
            "name": "work",
            "preset": "openai",
            "account": None,
            "address": None,
            "model": None,
            "daily_limit": None,
        },
    )()
    cli.embeddings_command(args)
    assert printed and printed[-1]["status"] == "SET"
    assert KEY not in json.dumps(printed[-1])
    assert remote_embeddings.read_key(home, "work") == KEY
    # The re-embed job is queued, because the provider is not interchangeable with the local model.
    assert printed[-1]["reembed"]["queued"] is True
    # `embeddings set --remote work` selects it.
    cli.embeddings_command(type("Args", (), {"embeddings_command": "set", "remote": "work"})())
    assert printed[-1]["choice"] == "remote"
    # `embeddings provider remove` deletes both and returns the choice to `local`.
    cli.embeddings_command(
        type("Args", (), {"embeddings_command": "provider", "provider_command": "remove", "name": "work"})()
    )
    assert printed[-1]["status"] == "REMOVED"
    assert remote_embeddings.read_key(home, "work") is None
    assert remote_embeddings.read_record() is None
    with connect(db) as conn:
        assert embedding_settings.read_choice(conn) == "local"


# --- 12. one outbound text, and the switch that fails closed (ADR 0021 §3) -------------------------------------------

def test_the_merge_and_the_learning_pass_send_the_one_outbound_text(home: Path, db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """The live merge and the learning pass build the text with ``outbound_text``, so the cache key hashes it."""
    monkeypatch.setattr(remote_embeddings, "_user_name", lambda: "someowner")
    from agi_maestro import finding_merge, learning

    repo = home.parent / "repo"
    (repo / "service.py").write_text(
        "value = int(request.args['n'])\n# see /home/someowner/notes.txt\n", encoding="utf-8"
    )
    finding = {
        "finding_id": "F-1",
        "title": "Unbounded integer operation",
        "check_id": "BUG-LOGIC",
        "file_path": "service.py",
        "line_start": 1,
        "line_end": 2,
    }
    remote = remote_embeddings.RemoteEmbeddingProvider(_record(), KEY, http=_Http())
    cache: dict[str, str] = {}
    text = finding_merge._text_of(finding, cache, repo, remote)
    assert text == remote_embeddings.outbound_text(finding, repo)
    assert "/home/someowner" not in text and str(repo) not in text
    # The local and the deterministic providers keep the local text: their thresholds were calibrated on it.
    local_text = finding_merge._text_of(finding, {}, repo, similarity.DeterministicShingleProvider())
    assert local_text == similarity.finding_text(finding, repo)
    # The learning pass's exemplar is the same outbound text for the same provider.
    assert learning.pattern_text(finding, remote) == remote_embeddings.outbound_text(finding, None)
    assert learning.pattern_text(finding) == similarity.finding_text(finding, None)


def test_a_never_project_is_not_reembedded_and_not_estimated(home: Path, db: Path) -> None:
    with connect(db) as conn:
        project_settings.set_settings(conn, "alpha", embeddings_remote="never")
        conn.commit()
        assert remote_embeddings.reembed_plan(conn, _FakeRemote())["findings"] == 0
        assert remote_embeddings.audit_estimate(conn)["source"].startswith("an estimate")
        project_settings.set_settings(conn, "alpha", embeddings_remote="allowed")
        conn.commit()
        assert remote_embeddings.reembed_plan(conn, _FakeRemote())["findings"] == 1
        assert remote_embeddings.audit_estimate(conn)["texts"] == 1


def test_a_newest_run_with_nothing_to_send_does_not_claim_there_is_no_run(home: Path, db: Path) -> None:
    with connect(db) as conn:
        conn.execute("UPDATE findings SET merged_into_finding_id='F-0' WHERE finding_id='F-1'")
        conn.commit()

        estimate = remote_embeddings.audit_estimate(conn, home=home)

    # The run is there, it just counts nothing: an estimate, and the reason names the run rather than its absence.
    assert estimate["source"] == "an estimate: the newest run has nothing that would be sent"
    assert estimate["texts"] == remote_embeddings.DEFAULT_AUDIT_TEXTS


class _SwitchRow:
    """A connection whose one project row carries the value the test names, or no row at all."""

    def __init__(self, value: Any) -> None:
        self.value = value

    def execute(self, sql: str, params: Any = ()) -> Any:
        value = self.value

        class _Cursor:
            def fetchone(self) -> Any:
                return None if value is _MISSING else {"embeddings_remote": value}

        return _Cursor()


_MISSING = object()


def test_the_switch_fails_closed_on_a_value_the_program_does_not_know() -> None:
    # The column's CHECK refuses a corrupt value, so the reader is what is tested: any value but `allowed` refuses.
    for value in ("never", "sometimes", "", None, "allow"):
        assert embedding_settings.project_refuses_remote(_SwitchRow(value), "alpha") is True, value
    assert embedding_settings.project_refuses_remote(_SwitchRow("allowed"), "alpha") is False
    # The stored value is normalized on write, so a case or a padding difference is the same answer.
    assert embedding_settings.project_refuses_remote(_SwitchRow(" ALLOWED "), "alpha") is False
    # A project that is not registered reads as the ADR's default: the owner's consent to the provider stands.
    assert embedding_settings.project_refuses_remote(_SwitchRow(_MISSING), "alpha") is False


def test_the_learning_pass_uses_the_projects_provider(home: Path, db: Path,
                                                      monkeypatch: pytest.MonkeyPatch) -> None:
    """A `never` project's learning pass never reaches the remote provider (ADR 0021 §3)."""
    from agi_maestro import learning

    remote_embeddings.write_record(_record())
    remote_embeddings.write_key(home, "work", KEY)
    http = _Http()
    monkeypatch.setattr(remote_embeddings, "default_http", http)
    monkeypatch.setitem(similarity.PROVIDER_FACTORIES, "local", lambda conn: _FakeLocal())
    with connect(db) as conn:
        embedding_settings.write_choice(conn, "remote")
        project_settings.set_settings(conn, "alpha", embeddings_remote="never")
        conn.execute(
            """INSERT INTO decisions(decision_id, finding_id, run_id, decision, channel, actor, created_at)
               VALUES(1, 'F-1', 'RUN-1', 'DISMISS', 'terminal', 'tester', datetime('now'))"""
        )
        conn.commit()
        result = learning.learn_from_decisions(conn, project_key="alpha")
        conn.commit()
        assert result["rules"] or result["created"]
    assert http.calls == []


# --- 13. the preview token survives the HTTP route's recompute (ADR 0019 §2.1, ADR 0021 §2) --------------------------

def _api_cookie(server: Any, password: str = "mango-tuesday-42") -> str:
    """Set the GUI password on the first call and sign in on the next, and answer the `Cookie` header."""
    origin = f"http://127.0.0.1:{server.port}"
    headers = {"Origin": origin, "X-AGI-Maestro": "1"}
    status, response_headers, _raw = _api_request(
        server, "POST", "/ui/api/password", headers=headers,
        body=json.dumps(password_payload(server.home, password)).encode("utf-8"),
    )
    if status == 409:
        status, response_headers, _raw = _api_request(
            server, "POST", "/ui/api/session", headers=headers,
            body=json.dumps({"password": password}).encode("utf-8"),
        )
    assert status == 200, _raw
    return response_headers["set-cookie"].split(";", 1)[0]


def _api_request(
    server: Any, method: str, path: str, *, cookie: str | None = None,
    headers: dict[str, str] | None = None, body: bytes | None = None,
) -> tuple[int, dict[str, str], bytes]:
    """One request with `http.client`; the headers come back lower-cased."""
    connection = http.client.HTTPConnection("127.0.0.1", server.port, timeout=20)
    try:
        sent = {"Host": f"127.0.0.1:{server.port}"}
        if cookie is not None:
            sent["Cookie"] = cookie
        if body is not None:
            sent["Content-Type"] = "application/json"
        sent.update(headers or {})
        connection.request(method, path, body=body, headers=sent)
        response = connection.getresponse()
        raw = response.read()
        return response.status, {name.lower(): value for name, value in response.getheaders()}, raw
    finally:
        connection.close()




def test_the_provider_set_commit_works_through_the_http_route(db: Path, home: Path,
                                                              monkeypatch: pytest.MonkeyPatch) -> None:
    """The preview token the route issues still matches when the commit recomputes the preview (ADR 0019 §2.1)."""
    from agi_maestro.engine import api

    monkeypatch.setattr(remote_embeddings, "default_http", _Http(dimensions=8))
    api.ensure_token(home)
    server = api.start_server(
        home=home, db_path=db, ensure=lambda *args, **kwargs: {"pid": 0, "started": False}
    )
    try:
        cookie = _api_cookie(server)
        origin = f"http://127.0.0.1:{server.port}"
        payload = {"name": "work", "preset": "openai", "key": KEY}
        status, _headers, raw = _api_request(
            server, "POST", "/ui/api/decisions/preview",
            cookie=cookie,
            headers={"Origin": origin, "X-AGI-Maestro": "1"},
            body=json.dumps({"family": "embeddings.provider_set", "payload": payload}).encode("utf-8"),
        )
        assert status == 200, raw
        preview = json.loads(raw.decode("utf-8"))
        assert preview["preview_token"]
        status, _headers, raw = _api_request(
            server, "POST", "/ui/api/decisions/commit",
            cookie=cookie,
            headers={"Origin": origin, "X-AGI-Maestro": "1"},
            body=json.dumps(
                {
                    "family": "embeddings.provider_set",
                    "payload": payload,
                    "preview_token": preview["preview_token"],
                    "password": "mango-tuesday-42",
                }
            ).encode("utf-8"),
        )
        assert status == 200, raw
        answer = json.loads(raw.decode("utf-8"))
        assert answer["result"]["status"] == "SET"
        assert answer["result"]["provider"] == "remote:work"
        assert KEY not in raw.decode("utf-8")
        assert remote_embeddings.read_key(home, "work") == KEY
        with connect(db) as conn:
            assert embedding_settings.read_choice(conn) == "remote"
    finally:
        server.stop()


# --- 14. the MCP usage schema carries the remote providers (ADR 0021 §5) ---------------------------------------------

def test_the_usage_tool_schema_carries_the_remote_embeddings(db: Path, home: Path,
                                                             monkeypatch: pytest.MonkeyPatch) -> None:
    from agi_maestro.mcp_server import TOOL_DEFINITIONS, validate_strict_schema

    remote_embeddings.write_record(_record(daily_limit=10))
    remote_embeddings.write_key(home, "work", KEY)
    with connect(db) as conn:
        provider = remote_embeddings.RemoteEmbeddingProvider(
            _record(daily_limit=10), KEY, conn=conn, http=_Http()
        )
        provider.embed(["one"])
        conn.commit()
    document = usage.build_usage(db)
    tool = next(tool for tool in TOOL_DEFINITIONS if tool["name"] == "agimaestro_usage")
    assert "remote_embeddings" in tool["outputSchema"]["properties"]
    assert tool["outputSchema"]["properties"]["remote_embeddings"]["items"]["additionalProperties"] is False
    validate_strict_schema(document, tool["outputSchema"], "output(agimaestro_usage)")
    assert document["remote_embeddings"][0]["requests"] == 1
    # A field the schema does not name is refused, so the schema is strict and not a shape.
    broken = json.loads(json.dumps(document))
    broken["remote_embeddings"][0]["key"] = KEY
    with pytest.raises(ValueError, match="additional properties"):
        validate_strict_schema(broken, tool["outputSchema"], "output(agimaestro_usage)")


# --- 15. no redirect, and the key never in an error (ADR 0021 §2) -----------------------------------------------------

def test_a_redirect_is_never_followed_and_the_key_never_travels() -> None:
    """The module's own transport answers the 3xx itself: the key never reaches the address it names."""
    reached: list[str] = []

    class _Target(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - the stdlib's name
            reached.append(self.path)
            self.send_response(200)
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args: Any) -> None:
            return

    target = HTTPServer(("127.0.0.1", 0), _Target)
    target_thread = threading.Thread(target=target.serve_forever, daemon=True)
    target_thread.start()

    class _Redirect(BaseHTTPRequestHandler):
        def do_POST(self) -> None:  # noqa: N802 - the stdlib's name
            length = int(self.headers.get("Content-Length") or 0)
            self.rfile.read(length)
            self.send_response(302)
            self.send_header("Location", f"http://127.0.0.1:{target.server_port}/stolen")
            self.send_header("Content-Length", "0")
            self.end_headers()

        def log_message(self, *args: Any) -> None:
            return

    redirect = HTTPServer(("127.0.0.1", 0), _Redirect)
    redirect_thread = threading.Thread(target=redirect.serve_forever, daemon=True)
    redirect_thread.start()
    try:
        record = _record(base_url=f"http://127.0.0.1:{redirect.server_port}/v1")
        provider = remote_embeddings.RemoteEmbeddingProvider(record, KEY)
        assert provider.embed(["hello"]) == [[]]
        assert provider.last_status == 302
        assert "302" in provider.last_error
        assert reached == []
    finally:
        for server, thread in ((redirect, redirect_thread), (target, target_thread)):
            server.shutdown()
            server.server_close()
            thread.join(timeout=10)


def test_the_literal_key_is_scrubbed_from_every_error_string(db: Path, home: Path) -> None:
    echoed = f"invalid key {KEY} for this account"
    http = _Http(status=401, error=echoed)
    provider = remote_embeddings.RemoteEmbeddingProvider(_record(), KEY, http=http)
    assert provider.embed(["one"]) == [[]]
    assert KEY not in provider.last_error and "<REDACTED>" in provider.last_error
    probe = remote_embeddings.probe(_record(), KEY, http=_Http(status=401, error=echoed))
    assert KEY not in probe["error"]
    # The usage row the alert reads carries the scrubbed reason, never the key.
    with connect(db) as conn:
        counted = remote_embeddings.RemoteEmbeddingProvider(_record(), KEY, conn=conn, http=http)
        counted.embed(["one"])
        conn.commit()
        row = conn.execute("SELECT last_error FROM embedding_remote_usage WHERE provider='work'").fetchone()
        assert KEY not in str(row["last_error"])
    # A key with no known prefix is scrubbed too: the literal value is replaced whatever its shape.
    custom = "cf-custom-0123456789abcdef"
    broken = remote_embeddings.RemoteEmbeddingProvider(
        _record(), custom, http=_Http(status=500, error=f"bad token {custom}")
    )
    broken.embed(["one"])
    assert custom not in broken.last_error


# --- 16. the fallback is one space, and the interchangeable pair shares the cache (ADR 0021 §4, §5) -------------------

def test_a_failure_switches_the_whole_call_to_the_fallback(home: Path, db: Path,
                                                           monkeypatch: pytest.MonkeyPatch) -> None:
    remote_embeddings.write_record(_record())
    remote_embeddings.write_key(home, "work", KEY)
    http = _Http(fail_after=0)
    monkeypatch.setattr(remote_embeddings, "default_http", http)
    monkeypatch.setitem(similarity.PROVIDER_FACTORIES, "local", lambda conn: _FakeLocal())
    with connect(db) as conn:
        embedding_settings.write_choice(conn, "remote")
        conn.commit()
        provider, _notice = embedding_settings.provider_for_project(conn, "alpha")
        assert provider.name == "remote:work"
        # A cached vector of the remote's space is never compared with a fresh one of the deterministic method's.
        similarity.store_cached_vector(conn, provider, "one", [1.0, 0.0, 0.0, 0.0])
        conn.commit()
        score = similarity.similarity_with_cache(conn, provider, "one", "two")
        assert provider.serving == "deterministic"
        assert provider.threshold == similarity.MERGE_THRESHOLD
        assert provider.uses_cache is False
        assert score == similarity.DeterministicShingleProvider().similarity("one", "two")
        # The whole call is one space: the deterministic vectors are not stored under the remote's key.
        assert similarity.get_cached_vector(conn, provider, "two") is None


def test_an_interchangeable_provider_shares_the_cache_and_skips_the_reembed(
    home: Path, db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    remote_embeddings.write_record(_record(model="@cf/baai/bge-m3"))
    remote_embeddings.write_key(home, "work", KEY)
    http = _Http()
    monkeypatch.setattr(remote_embeddings, "default_http", http)
    local = _FakeLocal()
    monkeypatch.setitem(similarity.PROVIDER_FACTORIES, "local", lambda conn: local)
    with connect(db) as conn:
        embedding_settings.write_model_ref(conn, _FakeLocal.model)
        remote_embeddings.record_interchangeability(
            conn, remote_embeddings.measure_interchangeability(local, _FakeRemote())
        )
        embedding_settings.write_choice(conn, "remote")
        conn.commit()
        provider, _notice = embedding_settings.provider_for_project(conn, "alpha")
        # The local model's vector is the remote provider's: the lookup reads the partner's key and sends nothing.
        similarity.store_cached_vector(conn, local, "one", [0.5, 0.5, 0.5, 0.5])
        conn.commit()
        assert similarity.get_cached_vector(conn, provider, "one") == [0.5, 0.5, 0.5, 0.5]
        vectors = similarity.embed_with_cache(conn, provider, ["one"])
        assert vectors == [[0.5, 0.5, 0.5, 0.5]]
        assert http.calls == []
    # The commit of the same provider does not queue a re-embed: the cache is shared. The route hands the commit the
    # plan the preview computed, so the measurement is the one the preview made.
    payload = {"name": "work", "preset": "openai", "model": "@cf/baai/bge-m3", "key": KEY}
    _name, _canonical, _document, plan = gui_decisions.recompute(
        db, "embeddings.provider_set", payload, home=home
    )
    result = _commit(db, "embeddings.provider_set", payload, home, plan=plan)
    assert result["interchangeable"] is True
    assert result["reembed"]["queued"] is False


def test_the_fallback_provider_does_not_claim_its_text_goes_off_the_machine(
    home: Path, db: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """ADR 0021 §3, §5: ``outbound`` follows the provider that serves, exactly as ``threshold`` and ``serving`` do.

    Once the remote provider has failed and the deterministic method serves, the text is embedded locally: sending it
    through ``outbound_from_text`` would mask paths and the user name that the local space was calibrated on.
    """
    remote_embeddings.write_record(_record())
    remote_embeddings.write_key(home, "work", KEY)
    http = _Http(fail_after=0)
    monkeypatch.setattr(remote_embeddings, "default_http", http)
    monkeypatch.setattr("getpass.getuser", lambda: "someuser")
    local_text = "ValueError in app/service.py raised for user someuser"
    with connect(db) as conn:
        embedding_settings.write_choice(conn, "remote")
        conn.commit()
        provider, _notice = embedding_settings.provider_for_project(conn, "alpha")
        assert provider.outbound is True
        assert similarity.space_text(local_text, provider) != local_text   # the redacted text, while it really sends
        provider.embed(["one"])                                            # the remote fails, the fallback takes over
        assert provider.serving == "deterministic"
        assert provider.outbound is False
        # The fallback embeds the local text, which is the space its own threshold was measured in.
        assert similarity.space_text(local_text, provider) == local_text


# --- 17. the re-embed job (ADR 0021 §4) ------------------------------------------------------------------------------

def _many_findings(db: Path, count: int) -> None:
    """Seed ``count`` findings with distinct texts, so the re-embed runs more than one batch."""
    with connect(db) as conn:
        for index in range(count):
            conn.execute(
                """INSERT INTO findings(
                       finding_id, project_key, run_id, fingerprint, title, category, check_id, evidence_class,
                       severity, confidence, file_path, line_start, line_end, evidence, impact, recommendation,
                       lifecycle, verification_status, execution_eligible, remediation_safe,
                       evidence_validation_status, last_seen_run_id)
                   VALUES(?, 'alpha', 'RUN-1', ?, ?, 'V3', 'BUG-LOGIC', 'E2', 'HIGH', 'CONFIRMED', 'service.py',
                          1, 1, 'x', 'y', 'z', 'OPEN', 'VERIFIED', 1, 1, 'PASSED', 'RUN-1')""",
                (f"F-X{index}", f"fp-x{index}", f"Distinct finding {index}"),
            )
        conn.commit()


def test_the_reembed_job_stops_between_batches_and_keeps_them(db: Path, home: Path,
                                                              monkeypatch: pytest.MonkeyPatch) -> None:
    remote_embeddings.write_record(_record())
    remote_embeddings.write_key(home, "work", KEY)
    monkeypatch.setattr(remote_embeddings, "default_http", _Http())
    _many_findings(db, 40)
    with connect(db) as conn:
        embedding_settings.write_choice(conn, "remote")
        conn.commit()
    checks: list[int] = []

    def _cancelled() -> bool:
        checks.append(1)
        return len(checks) >= 1

    job = {"job_id": "JOB-C", "kind": reembed.EMBEDDINGS_REEMBED_KIND, "payload_json": "{}"}
    ctx = kinds.JobContext(job=job, db_path=db, app_home=home, is_cancel_requested=_cancelled)
    with pytest.raises(kinds.Cancelled):
        reembed.embeddings_reembed_handler(ctx)
    # The batch that finished before the cancellation is committed, so the work is not lost.
    with connect(db) as conn:
        cached = conn.execute("SELECT COUNT(*) FROM embedding_cache").fetchone()[0]
    assert cached == remote_embeddings.EMBED_BATCH_SIZE


def test_the_reembed_job_is_not_a_success_when_the_provider_falls_back(
    db: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    remote_embeddings.write_record(_record())
    remote_embeddings.write_key(home, "work", KEY)
    monkeypatch.setattr(remote_embeddings, "default_http", _Http(fail_after=0))
    monkeypatch.setitem(similarity.PROVIDER_FACTORIES, "local", lambda conn: _FakeLocal())
    with connect(db) as conn:
        embedding_settings.write_choice(conn, "remote")
        conn.commit()
    job = {"job_id": "JOB-F", "kind": reembed.EMBEDDINGS_REEMBED_KIND, "payload_json": "{}"}
    result = reembed.embeddings_reembed_handler(kinds.JobContext(job=job, db_path=db, app_home=home))
    assert result.outcome == kinds.OUTCOME_FAILED
    assert "fell back" in str(result.error)
    with connect(db) as conn:
        assert conn.execute("SELECT COUNT(*) FROM embedding_cache").fetchone()[0] == 0


# --- 18. the record's own validation, and the sibling table (ADR 0021 §2) ---------------------------------------------

def test_the_record_table_is_validated_without_coercion(home: Path) -> None:
    base = {
        "name": "work",
        "preset": "openai",
        "base_url": "https://api.openai.com/v1",
        "model": "text-embedding-3-small",
        "daily_limit": 10,
    }
    assert remote_embeddings.validate_table({"embeddings": {"remote": dict(base)}}).name == "work"
    for broken in (
        dict(base, model=""),
        dict(base, model="   "),
        dict(base, preset="nope"),
        dict(base, daily_limit=0),
        dict(base, daily_limit=-1),
        dict(base, daily_limit=True),
        dict(base, daily_limit="10"),
        dict(base, daily_limit=1_000_001),
    ):
        with pytest.raises(remote_embeddings.RemoteEmbeddingError):
            remote_embeddings.validate_table({"embeddings": {"remote": broken}})
    # A record the program refuses reads as no provider at all: a typo never turns one on.
    paths.config_path().write_text(
        "[embeddings.remote]\nname = \"work\"\npreset = \"openai\"\n"
        "base_url = \"https://api.openai.com/v1\"\nmodel = \"\"\ndaily_limit = 10\n",
        encoding="utf-8",
    )
    assert remote_embeddings.read_record() is None


def test_a_config_file_that_cannot_be_parsed_is_no_provider(home: Path) -> None:
    paths.config_path().write_text("[embeddings.remote\nname = ", encoding="utf-8")
    assert remote_embeddings.read_record() is None
    assert remote_embeddings.provider_for_choice(None)[0].name == "deterministic"


def test_removing_the_record_keeps_a_sibling_table(home: Path) -> None:
    paths.config_path().write_text(
        "[engine]\nmax_jobs = 3\n\n[embeddings]\nprovider = \"x\"\n\n[embeddings.remote]\n"
        "name = \"work\"\npreset = \"openai\"\nbase_url = \"https://api.openai.com/v1\"\n"
        "model = \"text-embedding-3-small\"\ndaily_limit = 10\n",
        encoding="utf-8",
    )
    assert remote_embeddings.remove_record() is True
    text = paths.config_path().read_text(encoding="utf-8")
    assert "[embeddings.remote]" not in text
    assert 'provider = "x"' in text and "max_jobs = 3" in text
    assert remote_embeddings.read_record() is None


# --- 19. the usage honours the clock, and the CLI never takes the key from argv (ADR 0021 §2, §5) ---------------------

def test_the_usage_document_honours_the_clock(db: Path, home: Path) -> None:
    remote_embeddings.write_record(_record(daily_limit=10))
    with connect(db) as conn:
        remote_embeddings.record_requests(conn, "work", 2)
        conn.commit()
    today = datetime.now(timezone.utc)
    assert usage.build_usage(db, now=today)["remote_embeddings"][0]["requests"] == 2
    older = today - timedelta(days=3)
    entry = usage.build_usage(db, now=older)["remote_embeddings"][0]
    assert entry["requests"] == 0 and entry["day"] == older.strftime("%Y-%m-%d")


def test_the_terminal_reads_the_key_from_the_environment_or_stdin(
    monkeypatch: pytest.MonkeyPatch
) -> None:
    import io
    import sys as _sys

    from agi_maestro import cli

    monkeypatch.setenv(cli.EMBEDDINGS_KEY_ENV, KEY)
    assert cli._embeddings_key_from_input() == KEY
    monkeypatch.delenv(cli.EMBEDDINGS_KEY_ENV)
    monkeypatch.setattr(_sys, "stdin", io.StringIO(f"{OTHER_KEY}\n"))
    assert cli._embeddings_key_from_input() == OTHER_KEY
    # The parser has no `--key`: the key is never in argv.
    parser = cli.build_parser()
    with pytest.raises(SystemExit):
        parser.parse_args(["embeddings", "provider", "add", "--name", "w", "--preset", "openai", "--key", KEY])


# --- 20. one text function per provider space (ADR 0021 §3, §4) ------------------------------------------------------

class _CountingLocal:
    """The local model provider as the merge and the re-embed see it: a name, a model, and the texts it was asked.

    It has no ``outbound`` attribute, exactly as ``OllamaEmbeddingProvider`` has none, so it is the provider whose
    space is the local text.
    """

    name = "ollama"
    model = "bge-m3:567m@7907646426070047a77226ac3e684fbbe8410524f7b4a74d02837e43f2146bab"
    uses_cache = True
    threshold = similarity.MERGE_THRESHOLD_LOCAL

    def __init__(self) -> None:
        self.embedded: list[str] = []

    def embed(self, texts: Any) -> list[list[float]]:
        self.embedded.extend(list(texts))
        # One vector for every text, so the two findings of the pair score 1.0 and the merge is the similarity's.
        return [[1.0, 0.0, 0.0, 0.0] for _ in texts]

    def similarity(self, left: str, right: str) -> float:
        return 1.0


def _seed_drift_pair(db: Path, repo: Path, user: str) -> None:
    """Two findings of one file in two runs, whose text carries an absolute path and the OS user name."""
    (repo / "service.py").write_text(
        f"value = int(request.args['n'])\n# see /home/{user}/notes.txt and ask {user}\n", encoding="utf-8"
    )
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status, finished_at) "
            "VALUES('RUN-2', 'alpha', 'COMPLETED', datetime('now'))"
        )
        conn.execute(
            """INSERT INTO findings(
                   finding_id, project_key, run_id, fingerprint, title, category, check_id, evidence_class,
                   severity, confidence, file_path, line_start, line_end, evidence, impact, recommendation,
                   lifecycle, verification_status, execution_eligible, remediation_safe,
                   evidence_validation_status, last_seen_run_id, first_seen_run_id)
               VALUES('F-2', 'alpha', 'RUN-2', 'fp-2', 'Unbounded integer operation in the handler', 'V3',
                      'BUG-LOGIC', 'E2',
                      'HIGH', 'CONFIRMED', 'service.py', 1, 2, 'x', 'y', 'z', 'OPEN', 'VERIFIED', 1, 1,
                      'PASSED', 'RUN-2', 'RUN-2')"""
        )
        conn.execute("UPDATE findings SET line_end=2 WHERE finding_id='F-1'")
        conn.commit()


def test_a_local_reembed_is_read_back_by_the_merge(home: Path, db: Path) -> None:
    """The plan builds the text the live path builds, so a local re-embed's vectors are the ones matching reads.

    The finding's text carries an absolute path and the OS user name, which ``outbound_text`` masks: a plan that
    always built the outbound text would hash a text the merge never builds, and the merge would embed the pair again
    (ADR 0021 §3, §4).
    """
    from agi_maestro import finding_merge

    repo = home.parent / "repo"
    user = remote_embeddings._user_name()
    _seed_drift_pair(db, repo, user)
    local = _CountingLocal()
    with connect(db) as conn:
        finding = dict(conn.execute("SELECT * FROM findings WHERE finding_id='F-1'").fetchone())
        local_text = similarity.finding_text(finding, repo)
        # The text really carries the machine: the two spaces differ, which is what the hash split was about.
        assert f"/home/{user}" in local_text
        assert remote_embeddings.outbound_text(finding, repo) != local_text
        # The plan builds the local text for a provider that does not send it, and keys it by that text's hash.
        plan = remote_embeddings.reembed_plan(conn, local)
        assert plan["texts"] == 2
        expected = {
            similarity.text_hash(similarity.finding_text(dict(row), repo))
            for row in conn.execute(
                "SELECT * FROM findings WHERE finding_id IN ('F-1','F-2')"
            ).fetchall()
        }
        assert set(plan["texts_by_hash"]) == expected
        # The plan did not redact: a local provider is given the local text, never the outbound one.
        assert all(f"/home/{user}" in text for text in plan["texts_by_hash"].values())
        result = remote_embeddings.reembed(conn, local, plan=plan)
        conn.commit()
        assert result["embedded"] == 2 and result["failed"] == 0
        assert len(local.embedded) == 2
        # The merge reads those vectors back: the provider is not asked for either text again.
        local.embedded.clear()
        merged = finding_merge.merge_run_findings(
            conn, project_key="alpha", audit_run_id="RUN-2", repo_path=repo, provider=local
        )
        conn.commit()
        assert merged["count"] == 1 and merged["merged"][0]["method"] == "fingerprint_drift"
        assert local.embedded == [], "the re-embed's vectors were read back, not recomputed"


def test_the_interchangeable_pair_hashes_the_same_key_in_both_spaces(home: Path, db: Path) -> None:
    """The cache key is the finding's canonical text, so the local model's vectors are the remote provider's too."""
    from agi_maestro import finding_merge

    repo = home.parent / "repo"
    user = remote_embeddings._user_name()
    _seed_drift_pair(db, repo, user)
    local = _CountingLocal()
    remote = remote_embeddings.RemoteEmbeddingProvider(_record(model="@cf/baai/bge-m3"), KEY, http=_Http())
    with connect(db) as conn:
        # The local model wrote the vectors, keyed by the finding's canonical text.
        remote_embeddings.reembed(conn, local)
        conn.commit()
        assert len(local.embedded) == 2
        # The remote provider reads them: the interchangeable pair hashes the same key in both spaces.
        remote.cache_partners = (local,)
        finding = dict(conn.execute("SELECT * FROM findings WHERE finding_id='F-1'").fetchone())
        digest = similarity.text_hash(similarity.finding_text(finding, repo))
        outbound = remote_embeddings.outbound_text(finding, repo)
        assert similarity.get_cached_vector(conn, remote, outbound, digest=digest) == [1.0, 0.0, 0.0, 0.0]
        # And the merge, which keys by the canonical text, reads the same row.
        local.embedded.clear()
        merged = finding_merge.merge_run_findings(
            conn, project_key="alpha", audit_run_id="RUN-2", repo_path=repo, provider=local
        )
        conn.commit()
        assert merged["count"] == 1 and local.embedded == []


# --- 21. the calibration cosine is not part of the hashed preview (ADR 0019 §2.1, ADR 0021 §4) -----------------------

class _DriftingLocal(_CountingLocal):
    """A local model whose vectors move a little on every call, and stay the remote model's (cosine >= 0.99)."""

    def __init__(self) -> None:
        super().__init__()
        self.calls = 0

    def embed(self, texts: Any) -> list[list[float]]:
        self.calls += 1
        self.embedded.extend(list(texts))
        return [[value + 0.5 * self.calls for value in _vector(text, 8)] for text in texts]


class _DriftingHttp(_Http):
    """A provider whose vectors move a little on every call, and stay the local model's (cosine >= 0.99)."""

    def __init__(self) -> None:
        super().__init__(dimensions=8)
        self.rounds = 0

    def __call__(self, url: str, body: dict[str, Any], headers: Any, timeout: float) -> tuple[int, Any, str]:
        self.rounds += 1
        self.calls.append({"url": url, "body": json.loads(json.dumps(body)), "headers": dict(headers),
                           "timeout": timeout})
        return 200, {
            "data": [
                {"embedding": [value + 0.5 * self.rounds for value in _vector(text, 8)]}
                for text in body["input"]
            ]
        }, ""


def test_the_calibration_cosine_is_not_hashed_into_the_preview_items(
    db: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """A provider whose vectors are not bit-identical between the preview and the commit still commits (ADR 0019 §2.1).

    The cosine is a live measurement of the moment, like the probe's time: it is a warning, which the preview token
    does not hash, and only the verdict is an item. A cosine inside ``items`` would answer ``409 state_changed`` for a
    state that did not move.
    """
    from agi_maestro.engine import api

    local = _DriftingLocal()
    monkeypatch.setitem(similarity.PROVIDER_FACTORIES, "local", lambda conn: local)
    monkeypatch.setattr(remote_embeddings, "default_http", _DriftingHttp())
    with connect(db) as conn:
        embedding_settings.write_model_ref(conn, _CountingLocal.model)
        conn.commit()
    payload = {"name": "work", "preset": "openai", "model": "@cf/baai/bge-m3", "key": KEY}
    first = gui_decisions.recompute(db, "embeddings.provider_set", payload, home=home)
    second = gui_decisions.recompute(db, "embeddings.provider_set", payload, home=home)
    first_measurement = first[3]["measurement"]
    second_measurement = second[3]["measurement"]
    assert first_measurement["interchangeable"] is True
    assert second_measurement["interchangeable"] is True
    # The measurement really moved between the two calls: the cosine is a live number, not a fact of the decision.
    assert first_measurement["min_cosine"] != second_measurement["min_cosine"]
    # Only the verdict is an item; the cosine is a warning the token does not hash.
    items = json.dumps(first[2]["items"])
    assert str(first_measurement["min_cosine"]) not in items
    assert "interchangeable" in items
    assert any(str(first_measurement["min_cosine"]) in warning for warning in first[2]["warnings"])
    # The commit path recomputes the preview and compares the token: it must not see a changed state.
    api.ensure_token(home)
    server = api.start_server(
        home=home, db_path=db, ensure=lambda *args, **kwargs: {"pid": 0, "started": False}
    )
    try:
        cookie = _api_cookie(server)
        origin = f"http://127.0.0.1:{server.port}"
        status, _headers, raw = _api_request(
            server, "POST", "/ui/api/decisions/preview",
            cookie=cookie,
            headers={"Origin": origin, "X-AGI-Maestro": "1"},
            body=json.dumps({"family": "embeddings.provider_set", "payload": payload}).encode("utf-8"),
        )
        assert status == 200, raw
        preview = json.loads(raw.decode("utf-8"))
        status, _headers, raw = _api_request(
            server, "POST", "/ui/api/decisions/commit",
            cookie=cookie,
            headers={"Origin": origin, "X-AGI-Maestro": "1"},
            body=json.dumps(
                {
                    "family": "embeddings.provider_set",
                    "payload": payload,
                    "preview_token": preview["preview_token"],
                    "password": "mango-tuesday-42",
                }
            ).encode("utf-8"),
        )
        assert status == 200, raw
        answer = json.loads(raw.decode("utf-8"))
        assert answer["result"]["status"] == "SET"
        assert answer["result"]["interchangeable"] is True
    finally:
        server.stop()


# --- 22. the record write keeps its siblings (ADR 0021 §2) -----------------------------------------------------------

def test_writing_the_record_changes_only_the_remote_table(home: Path) -> None:
    """``write_record`` writes ``[embeddings.remote]`` and leaves a sibling key and table exactly as they were."""
    config = paths.config_path()
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text(
        "# the embeddings settings\n"
        "[embeddings]\n"
        "local_model = \"bge-m3\"\n"
        "\n"
        "# a sibling table\n"
        "[embeddings.other]\n"
        "note = \"kept\"\n"
        "\n"
        "[retention]\n"
        "record_days = 30\n",
        encoding="utf-8",
    )
    remote_embeddings.write_record(_record())
    loaded = paths.load_config()
    assert loaded["embeddings"]["local_model"] == "bge-m3"
    assert loaded["embeddings"]["other"] == {"note": "kept"}
    assert loaded["embeddings"]["remote"]["name"] == "work"
    assert loaded["retention"] == {"record_days": 30}
    text = config.read_text(encoding="utf-8")
    assert "# the embeddings settings" in text and "# a sibling table" in text
    assert text.count("[embeddings.remote]") == 1
    # A second write replaces the one table in place and still keeps the siblings.
    remote_embeddings.write_record(_record(daily_limit=7))
    loaded = paths.load_config()
    assert loaded["embeddings"]["remote"]["daily_limit"] == 7
    assert loaded["embeddings"]["local_model"] == "bge-m3"
    assert loaded["embeddings"]["other"] == {"note": "kept"}
    assert config.read_text(encoding="utf-8").count("[embeddings.remote]") == 1
    # And removing it leaves them too.
    assert remote_embeddings.remove_record() is True
    loaded = paths.load_config()
    assert "remote" not in loaded["embeddings"]
    assert loaded["embeddings"]["local_model"] == "bge-m3"
    assert loaded["embeddings"]["other"] == {"note": "kept"}


# --- 23. a read never writes, and a real attempt counts once (ADR 0021 §5) --------------------------------------------

def test_a_read_only_surface_never_writes_and_a_real_call_counts_once(home: Path, db: Path) -> None:
    """``status``, ``embeddings show`` and the GUI's choice document never write; a real call records once a day."""
    remote_embeddings.write_record(_record())
    # No key file: the provider cannot serve, and the reason is the one the alert names.
    with connect(db) as conn:
        embedding_settings.write_choice(conn, "remote")
        conn.commit()
        for _ in range(3):
            document = embedding_settings.choice_document(conn)
            assert document["reason"] == remote_embeddings.KEY_MISSING_REASON
            assert document["remote"]["key_present"] is False
        assert conn.execute("SELECT COUNT(*) FROM embedding_remote_usage").fetchone()[0] == 0
        # A real embedding call — the merge's own path — records it, once.
        provider, notice = embedding_settings.provider_for_project(conn, "alpha")
        assert notice == remote_embeddings.KEY_MISSING_REASON
        assert provider.name == similarity.PROVIDER_DETERMINISTIC
        assert similarity.similarity_with_cache(conn, provider, "one", "two") >= 0.0
        row = conn.execute(
            "SELECT failures, last_error FROM embedding_remote_usage WHERE provider='work'"
        ).fetchone()
        assert int(row["failures"]) == 1
        assert remote_embeddings.KEY_MISSING_REASON in str(row["last_error"])
        # A second run the same day does not count again: the alert counts attempts, not reads.
        again, _notice = embedding_settings.provider_for_project(conn, "alpha")
        similarity.similarity_with_cache(conn, again, "one", "two")
        assert int(
            conn.execute("SELECT failures FROM embedding_remote_usage WHERE provider='work'").fetchone()[0]
        ) == 1
        # The re-embed job's own path records it too, and still only once.
        assert remote_embeddings.reembed(conn, again)["failed"] == 0
        assert int(
            conn.execute("SELECT failures FROM embedding_remote_usage WHERE provider='work'").fetchone()[0]
        ) == 1


# --- 24. the re-embed job compares the provider name to the constant (ADR 0021 §4) -----------------------------------

def test_the_reembed_job_refuses_the_deterministic_method_by_its_constant(
    db: Path, home: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """The guard reads ``similarity.PROVIDER_DETERMINISTIC``, so a renamed constant still refuses the job."""

    class _Renamed(similarity.DeterministicShingleProvider):
        name = "shingles-renamed"

    monkeypatch.setattr(similarity, "PROVIDER_DETERMINISTIC", "shingles-renamed")
    monkeypatch.setitem(similarity.PROVIDER_FACTORIES, "deterministic", lambda conn: _Renamed())
    with connect(db) as conn:
        embedding_settings.write_choice(conn, "deterministic")
        conn.commit()
    job = {"job_id": "JOB-3", "kind": reembed.EMBEDDINGS_REEMBED_KIND, "payload_json": "{}"}
    result = reembed.embeddings_reembed_handler(kinds.JobContext(job=job, db_path=db, app_home=home))
    assert result.outcome == kinds.OUTCOME_FAILED
    assert "deterministic method" in str(result.error)


# --- 25. the usage period is honoured for the remote providers (ADR 0021 §5) -----------------------------------------

def test_the_usage_period_is_honoured_for_the_remote_embeddings(db: Path, home: Path) -> None:
    """``7d``, ``30d`` and ``month`` count every day of the period, not only its last one."""
    remote_embeddings.write_record(_record(daily_limit=10))
    now = datetime(2026, 3, 20, 12, 0, tzinfo=timezone.utc)
    with connect(db) as conn:
        for day, requests in (
            (remote_embeddings.day_of(now), 2),
            (remote_embeddings.day_of(now - timedelta(days=3)), 5),
            (remote_embeddings.day_of(now - timedelta(days=40)), 9),
        ):
            conn.execute(
                "INSERT INTO embedding_remote_usage(provider, day, requests, failures, updated_at) "
                "VALUES('work', ?, ?, 0, datetime('now'))",
                (day, requests),
            )
        conn.commit()
    today = usage.build_usage(db, period="today", now=now)["remote_embeddings"][0]
    assert today["requests"] == 2 and today["day"] == "2026-03-20"
    week = usage.build_usage(db, period="7d", now=now)["remote_embeddings"][0]
    assert week["requests"] == 7 and week["day"] == "2026-03-20"
    month = usage.build_usage(db, period="month", now=now)["remote_embeddings"][0]
    assert month["requests"] == 7
    # The 40-day-old row is outside every period but the 30-day one, which is cut to the retention limit.
    assert usage.build_usage(db, period="30d", now=now)["remote_embeddings"][0]["requests"] == 7


# --- 26. the report says which method matched (ADR 0021 §3) ----------------------------------------------------------

def test_the_review_report_names_the_matching_method(db: Path, home: Path) -> None:
    """Every report says which method matched: the provider, its model and the reason a fallback served."""
    from agi_maestro import review
    from agi_maestro.db import record_event

    with connect(db) as conn:
        record_event(
            conn,
            "VERIFIED_REPORT_FINALIZED",
            project_key="alpha",
            run_id="RUN-1",
            details={
                "stats": {
                    "match_provider": "remote:work",
                    "match_model": "@cf/baai/bge-m3",
                    "match_threshold": 0.8,
                    "match_fallback_reason": remote_embeddings.LIMIT_REACHED_REASON,
                }
            },
            app_home=home,
        )
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status, finished_at) "
            "VALUES('RUN-2', 'alpha', 'COMPLETED', datetime('now'))"
        )
        conn.commit()
    report = review.generate_review_report(db, project_key="alpha", run_id="RUN-1")
    assert "## 8. Matching Method" in report
    assert "`remote:work`" in report and "`@cf/baai/bge-m3`" in report
    assert "**Threshold:** `0.8`" in report
    assert remote_embeddings.LIMIT_REACHED_REASON in report
    # A run that recorded none says so instead of claiming the choice's provider.
    other = review.generate_review_report(db, project_key="alpha", run_id="RUN-2")
    assert "## 8. Matching Method" in other
    assert "recorded no matching method" in other
