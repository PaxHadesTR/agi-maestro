"""The local model provider of ADR 0016 §4: the registry, the runtime, the install, the pull and the provider.

Every test here is hermetic. No test downloads an installer or an archive, runs ``winget``/``brew``/an installer,
starts Ollama, pulls a model or calls a real model: the downloader, the runner, the HTTP transport and the runtime
probe are all fakes, and the checksum verification is the real one against a fake opener's bytes. An autouse fixture
also removes the machine's own Ollama (its binary, its default install path, its PATH entry, its API and
``OLLAMA_HOST``) and the interpreter's ``compression.zstd``, so a developer's machine cannot change a result.

The threshold calibration is the one the ADR asks for. The real model is never called in a test, so the calibration
uses a fake provider whose cosine is the label: the same-defect pairs score 0.95 and the distinct pairs 0.55, and
``MERGE_THRESHOLD_LOCAL`` sits between them with a margin on both sides. That proves the decision flips at the
threshold; it does not prove 0.80 is right for every model, which is why the gate re-checks it on real data.
"""

from __future__ import annotations

import builtins
import hashlib
import io
import json
import math
import sys
import tarfile
import types
import urllib.request
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import cli, embedding_settings, finding_merge, local_models, similarity  # noqa: E402
from agi_maestro.cli_exit import NeedsHuman  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402

GIB = 1024 ** 3
BASE_URL = "http://127.0.0.1:11434"
NOMIC = local_models.REGISTRY[2]
SETUP_URL = f"{local_models.OLLAMA_RELEASE_BASE}/{local_models.OLLAMA_SETUP_ASSET}"


@pytest.fixture(autouse=True)
def _hermetic(monkeypatch: pytest.MonkeyPatch) -> None:
    """No test sees the machine's Ollama, its PATH, ``OLLAMA_HOST`` or Python's ``compression.zstd``.

    A real run failed on a machine that has Ollama installed at its default path: the default-path lookup found the
    real binary, and the interpreter's own ``compression.zstd`` took the extraction path a test meant to fake. Every
    test starts from none of those seams, and a test that needs one replaces it itself.
    """
    monkeypatch.delenv("OLLAMA_HOST", raising=False)
    monkeypatch.setattr(local_models.shutil, "which", lambda name: None)
    monkeypatch.setattr(local_models.paths, "ollama_default_executables", lambda env=None: ())
    monkeypatch.setattr(local_models, "python_zstd", lambda: None)
    # A real Ollama that happens to be running on this machine is not a test fixture either.
    monkeypatch.setattr(local_models, "default_http", lambda *args, **kwargs: (0, None, "no network in a test"))


# --- fakes ---------------------------------------------------------------------------------------------------------

class FakeOllama:
    """A stand-in for the loopback Ollama API: no socket, no model, no download.

    ``answering=False`` is a server that is not running (status 0, like a refused connection). ``embeddings`` is the
    function one ``/api/embed`` call uses; it defaults to a constant vector, so every pair scores 1.0.
    """

    def __init__(
        self,
        *,
        answering: bool = True,
        version: str = "0.40.21",
        models: list[dict[str, Any]] | None = None,
        embeddings: Any = None,
        pull_status: int = 200,
        pull_body: dict[str, Any] | None = None,
    ) -> None:
        self.answering = answering
        self.version = version
        self.models = list(models or [])
        self.embeddings = embeddings
        self.pull_status = pull_status
        self.pull_body = {"status": "success"} if pull_body is None else pull_body
        self.calls: list[tuple[str, str, Any]] = []
        self.embed_calls = 0

    def __call__(self, method: str, url: str, body: dict[str, Any] | None,
                 timeout: float) -> tuple[int, Any, str]:
        self.calls.append((method, url, body))
        if not self.answering:
            return 0, None, "connection refused"
        if url.endswith("/api/version"):
            return 200, {"version": self.version}, ""
        if url.endswith("/api/tags"):
            return 200, {"models": self.models}, ""
        if url.endswith("/api/pull"):
            return self.pull_status, self.pull_body, ""
        if url.endswith("/api/embed"):
            self.embed_calls += 1
            texts = list((body or {}).get("input") or [])
            vectors = self.embeddings(texts) if self.embeddings else [[1.0, 0.0] for _ in texts]
            return 200, {"embeddings": vectors}, ""
        return 404, None, "not found"


class _FakeResponse:
    """The bytes one download reads, with the final URL a redirect would report."""

    def __init__(self, payload: bytes, url: str) -> None:
        self._payload = payload
        self._offset = 0
        self._url = url

    def read(self, size: int = -1) -> bytes:
        if size is None or size < 0:
            chunk = self._payload[self._offset:]
            self._offset = len(self._payload)
            return chunk
        chunk = self._payload[self._offset:self._offset + size]
        self._offset += len(chunk)
        return chunk

    def geturl(self) -> str:
        return self._url

    def __enter__(self) -> _FakeResponse:
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False


class _FakeOpener:
    """A stand-in for the download opener: it serves ``payload`` and records the request."""

    def __init__(self, payload: bytes, url: str) -> None:
        self.payload = payload
        self.url = url
        self.requests: list[Any] = []

    def open(self, request: Any, timeout: float | None = None) -> _FakeResponse:
        self.requests.append(request)
        return _FakeResponse(self.payload, self.url)


class _FakeRunner:
    """A stand-in for ``subprocess.run``: records every argv and never starts a real program."""

    def __init__(self, code: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.code = code
        self.stdout = stdout
        self.stderr = stderr
        self.calls: list[list[str]] = []

    def __call__(self, argv: list[str], timeout: float) -> tuple[int, str, str]:
        self.calls.append(list(argv))
        return self.code, self.stdout, self.stderr


def _write_tar(path: Path) -> None:
    """A tar with one ``bin/ollama`` entry, the shape the release archive has."""
    data = b"#!/bin/sh\n"
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w") as archive:
        info = tarfile.TarInfo("bin/ollama")
        info.size = len(data)
        archive.addfile(info, io.BytesIO(data))


class _ExtractingRunner(_FakeRunner):
    """A fake ``zstd``/``tar``: writes the tar (or the binary) where the real one would."""

    def __call__(self, argv: list[str], timeout: float) -> tuple[int, str, str]:
        self.calls.append(list(argv))
        if argv and argv[0] == "zstd":
            _write_tar(Path(argv[argv.index("-o") + 1]))
        elif argv and argv[0] == "tar":
            destination = Path(argv[argv.index("-C") + 1])
            (destination / "bin").mkdir(parents=True, exist_ok=True)
            (destination / "bin" / "ollama").write_bytes(b"#!/bin/sh\n")
        return 0, "", ""


def _downloader(payload: bytes) -> Any:
    """A fake downloader that runs the real verification against ``payload`` and a fake opener."""

    def fetch(url: str, target: Path, *, expected_sha256: str, max_bytes: int) -> Path:
        return local_models.download_asset(
            url, target, expected_sha256=expected_sha256, max_bytes=max_bytes,
            opener=_FakeOpener(payload, url),
        )

    return fetch


def _no_python_zstd(monkeypatch: pytest.MonkeyPatch) -> None:
    """Make the stdlib ``compression.zstd`` path unavailable, whatever the Python version is.

    ``from compression import zstd`` cannot be faked by replacing ``sys.modules['compression']``: the import system
    falls back to the real ``compression.zstd`` submodule, so the seam is the module's own ``python_zstd``.
    """
    monkeypatch.setattr(local_models, "python_zstd", lambda: None)


def _fake_zstd(monkeypatch: pytest.MonkeyPatch, module: Any) -> None:
    """Select the stdlib zstd path in a test, with a module that passes the bytes through or raises."""
    monkeypatch.setattr(local_models, "python_zstd", lambda: module)


def _pass_through_zstd() -> Any:
    """A stand-in for ``compression.zstd``: ``open`` returns the file's bytes, so the payload is already a tar."""
    return types.SimpleNamespace(open=lambda path, mode="rb": open(path, mode))


def _write_members(path: Path, members: list[tarfile.TarInfo]) -> None:
    """A tar with exactly these members, for the extraction refusals."""
    path.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(path, "w") as archive:
        for info in members:
            data = b"#!/bin/sh\n" if info.isreg() else b""
            info.size = len(data)
            archive.addfile(info, io.BytesIO(data) if info.isreg() else None)


def _plan(kind: str, payload: bytes, *, platform: str = "linux", asset: str = "asset.bin") -> local_models.InstallPlan:
    """A plan whose pinned checksum is ``payload``'s, so the real verification passes."""
    return local_models.InstallPlan(
        kind, platform, asset=asset, url=f"{local_models.OLLAMA_RELEASE_BASE}/{asset}",
        sha256=hashlib.sha256(payload).hexdigest(),
    )


def _absent() -> local_models.RuntimeStatus:
    return local_models.RuntimeStatus(False, reason=local_models.RUNTIME_MISSING_REASON)


def _present() -> local_models.RuntimeStatus:
    return local_models.RuntimeStatus(True, BASE_URL, version="0.40.21")


def _db(tmp_path: Path) -> Path:
    db = tmp_path / "db" / "agi-maestro.db"
    initialize(db)
    return db


def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    """A throw-away database and data directory, and the command line under test."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


def _tty(monkeypatch: pytest.MonkeyPatch, answer: str) -> None:
    """An interactive terminal whose one answer is ``answer``."""
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(builtins, "input", lambda: answer)


# --- the registry --------------------------------------------------------------------------------------------------

def test_the_registry_is_the_pinned_table() -> None:
    assert [model.rank for model in local_models.REGISTRY] == [1, 2, 3, 4, 5]
    assert [model.ref for model in local_models.REGISTRY] == [
        "bge-m3:567m", "mxbai-embed-large:335m", "nomic-embed-text:latest", "granite-embedding:30m",
        "all-minilm:22m",
    ]
    assert {model.license for model in local_models.REGISTRY} == {"MIT", "Apache-2.0"}
    assert all(len(model.digest) == 64 for model in local_models.REGISTRY)
    assert local_models.model_by_ref("nomic-embed-text:latest") is NOMIC
    assert local_models.model_by_ref("nomic-embed-text") is None
    # The memory estimate is ours and conservative: three times the download, at least 1 GB.
    assert local_models.REGISTRY[0].memory_estimate_bytes == 3 * local_models.REGISTRY[0].size_bytes
    assert NOMIC.memory_estimate_bytes == local_models.MIN_MEMORY_BYTES  # 3 x 274 MB is under the 1 GB floor
    assert local_models.REGISTRY[4].memory_estimate_bytes == local_models.MIN_MEMORY_BYTES


def test_choose_model_by_ram_and_disk() -> None:
    # Plenty of both: the best-ranked model.
    assert local_models.choose_model(64 * GIB, 100 * GIB) is local_models.REGISTRY[0]
    # Half the RAM is the budget: bge-m3's estimate is 3.47 GB, so 6 GB of RAM (a 3 GB budget) is not enough for it.
    assert local_models.choose_model(6 * GIB, 100 * GIB).rank == 2
    # 3 GB of RAM (a 1.5 GB budget) leaves only nomic-embed-text.
    assert local_models.choose_model(3 * GIB, 100 * GIB).ref == "nomic-embed-text:latest"
    # 1 GB of RAM (a 0.5 GB budget) fits nothing: the smallest estimate is the 1 GB floor.
    assert local_models.choose_model(1 * GIB, 100 * GIB) is None
    # The disk needs the download plus a quarter of it.
    assert local_models.choose_model(64 * GIB, 50_000_000) is None
    assert local_models.choose_model(64 * GIB, 60_000_000).ref == "all-minilm:22m"
    # An unreadable figure is not a guess.
    assert local_models.choose_model(None, 100 * GIB) is None
    assert local_models.choose_model(64 * GIB, None) is None


# --- the runtime ---------------------------------------------------------------------------------------------------

def test_detect_runtime_reads_the_api() -> None:
    status = local_models.detect_runtime(http=FakeOllama(), which=lambda name: None, env={})
    assert status.present and status.version == "0.40.21" and status.reason == ""


def test_detect_runtime_without_a_binary_or_an_api() -> None:
    status = local_models.detect_runtime(http=FakeOllama(answering=False), which=lambda name: None, env={})
    assert not status.present and status.reason == local_models.RUNTIME_MISSING_REASON


def test_detect_runtime_with_a_binary_that_does_not_answer() -> None:
    status = local_models.detect_runtime(
        http=FakeOllama(answering=False), which=lambda name: "/usr/local/bin/ollama", env={}
    )
    assert not status.present and status.reason == local_models.RUNTIME_NOT_ANSWERING_REASON
    assert status.executable == Path("/usr/local/bin/ollama")


def test_detect_runtime_starts_the_binary_and_waits() -> None:
    api = FakeOllama(answering=False)
    spawned: list[list[str]] = []

    def spawn(command: list[str]) -> None:
        spawned.append(command)
        api.answering = True

    status = local_models.detect_runtime(
        http=api, which=lambda name: "/usr/local/bin/ollama", env={}, start=True, spawn=spawn, wait_seconds=0.0
    )
    assert status.present and status.started
    # The command carries the platform's own path spelling: compare as a Path, never as a POSIX string.
    assert spawned == [[str(Path("/usr/local/bin/ollama")), "serve"]]


def test_a_stopped_api_is_startable_and_never_installed() -> None:
    executable = Path("/usr/local/bin/ollama")
    status = local_models.detect_runtime(
        http=FakeOllama(answering=False), which=lambda name: str(executable), env={}
    )
    assert not status.present and status.executable == executable
    assert status.startable and status.loopback


def test_detect_runtime_refuses_a_non_loopback_host() -> None:
    status = local_models.detect_runtime(
        http=FakeOllama(), which=lambda name: None, env={"OLLAMA_HOST": "http://10.0.0.5:11434"}
    )
    assert not status.present and "loopback" in status.reason
    assert status.loopback is False and status.executable is None and not status.startable


# --- the install plan ----------------------------------------------------------------------------------------------

def test_the_install_plan_per_platform() -> None:
    winget = local_models.install_plan(
        platform="windows", which=lambda name: "C:/winget.exe" if name == "winget" else None
    )
    assert winget.kind == "winget" and winget.argv == local_models.WINGET_ARGV
    assert "--scope" in winget.argv and "user" in winget.argv

    installer = local_models.install_plan(platform="windows", which=lambda name: None)
    assert installer.kind == "installer" and installer.downloads
    assert installer.asset == "OllamaSetup.exe"
    assert installer.url == SETUP_URL
    assert installer.sha256 == "613c3d713a2b2e40a24782a96a36748260e147c847d7be2d38a1666752db5cd2"

    linux = local_models.install_plan(platform="linux", machine="x86_64", which=lambda name: None)
    assert linux.kind == "archive" and linux.asset == "ollama-linux-amd64.tar.zst"
    assert linux.sha256 == "cd138f8e33433ad7d5c227859e7dc04f6333e69fb1ad1729da5d972602064d7b"

    arm = local_models.install_plan(platform="linux", machine="aarch64", which=lambda name: None)
    assert arm.kind == "none" and "no pinned checksum" in arm.reason

    brew = local_models.install_plan(
        platform="macos", which=lambda name: "/opt/homebrew/bin/brew" if name == "brew" else None
    )
    assert brew.kind == "brew" and brew.argv == ("brew", "install", "ollama")

    mac = local_models.install_plan(platform="macos", which=lambda name: None)
    assert mac.kind == "none" and "no pinned checksum" in mac.reason
    assert "ollama.com/download/mac" in mac.reason


def test_the_windows_installer_runs_silently(tmp_path: Path) -> None:
    payload = b"the installer"
    runner = _FakeRunner(0)
    result = local_models.install_runtime(
        _plan("installer", payload, platform="windows", asset="OllamaSetup.exe"),
        downloader=_downloader(payload), runner=runner, which=lambda name: None,
    )
    assert result.installed and result.kind == "installer"
    assert runner.calls and runner.calls[0][1:] == ["/VERYSILENT", "/NORESTART"]


def test_the_windows_installer_with_a_wrong_checksum_never_runs(tmp_path: Path) -> None:
    plan = local_models.install_plan(platform="windows", which=lambda name: None)
    runner = _FakeRunner(0)
    result = local_models.install_runtime(plan, downloader=_downloader(b"not the installer"), runner=runner)
    assert not result.installed and "not the pinned" in result.detail
    assert runner.calls == []


def test_winget_installs_without_a_download() -> None:
    plan = local_models.install_plan(
        platform="windows", which=lambda name: "C:/winget.exe" if name == "winget" else None
    )
    runner = _FakeRunner(0)
    result = local_models.install_runtime(plan, runner=runner, which=lambda name: None)
    assert result.installed and runner.calls == [list(local_models.WINGET_ARGV)]


def test_a_failing_winget_is_a_reason_not_a_crash() -> None:
    plan = local_models.install_plan(
        platform="windows", which=lambda name: "C:/winget.exe" if name == "winget" else None
    )
    result = local_models.install_runtime(plan, runner=_FakeRunner(1, stderr="no such package"))
    assert not result.installed and "exited 1" in result.detail and "no such package" in result.detail


def test_the_linux_archive_is_verified_and_extracted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _no_python_zstd(monkeypatch)
    monkeypatch.setattr(local_models.shutil, "which", lambda name: "/usr/bin/zstd" if name == "zstd" else None)
    payload = b"the archive"
    runner = _ExtractingRunner()
    target = tmp_path / "ollama"
    result = local_models.install_runtime(
        _plan("archive", payload, asset="ollama-linux-amd64.tar.zst"),
        downloader=_downloader(payload), runner=runner, target_dir=target,
    )
    assert result.installed and result.kind == "archive"
    assert (target / "bin" / "ollama").is_file()
    assert result.executable == target / "bin" / "ollama"
    assert runner.calls[0][0] == "zstd"


def test_the_linux_archive_with_a_wrong_checksum_installs_nothing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_python_zstd(monkeypatch)
    monkeypatch.setattr(local_models.shutil, "which", lambda name: "/usr/bin/zstd" if name == "zstd" else None)
    plan = local_models.install_plan(platform="linux", machine="x86_64", which=lambda name: None)
    runner = _ExtractingRunner()
    target = tmp_path / "ollama"
    result = local_models.install_runtime(plan, downloader=_downloader(b"not the archive"), runner=runner,
                                          target_dir=target)
    assert not result.installed and "not the pinned" in result.detail
    assert runner.calls == []
    assert not (target / "bin" / "ollama").exists()


def test_the_linux_archive_refuses_without_zstd(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _no_python_zstd(monkeypatch)
    monkeypatch.setattr(local_models.shutil, "which", lambda name: None)
    payload = b"the archive"
    result = local_models.install_runtime(
        _plan("archive", payload, asset="ollama-linux-amd64.tar.zst"),
        downloader=_downloader(payload), runner=_ExtractingRunner(), target_dir=tmp_path / "ollama",
    )
    assert not result.installed and "no zstd support" in result.detail


def test_the_linux_archive_uses_pythons_zstd_when_available(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_zstd(monkeypatch, _pass_through_zstd())
    archive = tmp_path / "archive.tar.zst"
    _write_tar(archive)  # the fake zstd passes the bytes through, so the payload is already a tar
    target = tmp_path / "ollama"
    assert local_models.extract_archive(archive, target) == "compression.zstd"
    assert (target / "bin" / "ollama").is_file()
    # The archive is streamed through tarfile: no multi-GB uncompressed .tar is left next to it.
    assert not archive.with_suffix("").exists()


def test_the_linux_archive_reports_a_zstd_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    class _FakeZstdError(Exception):
        """The stdlib ``compression.zstd.ZstdError`` stand-in: not an ``OSError``, like the real one."""

    def _open(path: Any, mode: str = "rb") -> Any:
        raise _FakeZstdError("Unable to decompress Zstandard data: Unknown frame descriptor")

    _fake_zstd(monkeypatch, types.SimpleNamespace(open=_open, ZstdError=_FakeZstdError))
    archive = tmp_path / "archive.tar.zst"
    archive.write_bytes(b"not really zstd")
    with pytest.raises(local_models.LocalModelError, match="could not be decompressed"):
        local_models.extract_archive(archive, tmp_path / "ollama")


def test_the_archive_refuses_a_path_that_escapes_the_target(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_zstd(monkeypatch, _pass_through_zstd())
    archive = tmp_path / "archive.tar.zst"
    _write_members(archive, [tarfile.TarInfo("../evil.sh")])
    with pytest.raises(local_models.LocalModelError, match="unsafe path"):
        local_models.extract_archive(archive, tmp_path / "ollama")
    assert not (tmp_path / "evil.sh").exists()


def test_the_archive_refuses_an_absolute_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _fake_zstd(monkeypatch, _pass_through_zstd())
    archive = tmp_path / "archive.tar.zst"
    _write_members(archive, [tarfile.TarInfo("/etc/evil.sh")])
    with pytest.raises(local_models.LocalModelError, match="unsafe path"):
        local_models.extract_archive(archive, tmp_path / "ollama")


def test_the_archive_refuses_a_link_that_points_outside(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _fake_zstd(monkeypatch, _pass_through_zstd())
    archive = tmp_path / "archive.tar.zst"
    link = tarfile.TarInfo("bin/ollama")
    link.type = tarfile.SYMTYPE
    link.linkname = "../../etc/passwd"
    _write_members(archive, [link])
    with pytest.raises(local_models.LocalModelError, match="link outside"):
        local_models.extract_archive(archive, tmp_path / "ollama")


def test_extract_archive_uses_the_which_seam(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    # The machine "has" zstd, the seam says it does not: only an extractor that reads the seam refuses.
    monkeypatch.setattr(local_models.shutil, "which", lambda name: "/usr/bin/" + name)
    archive = tmp_path / "archive.tar.zst"
    archive.write_bytes(b"not really zstd")
    with pytest.raises(local_models.LocalModelError, match="no zstd support"):
        local_models.extract_archive(archive, tmp_path / "ollama", which=lambda name: None)


def test_the_archive_install_passes_the_which_seam_through(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(local_models.shutil, "which", lambda name: "/usr/bin/" + name)
    payload = b"the archive"
    result = local_models.install_runtime(
        _plan("archive", payload, asset="ollama-linux-amd64.tar.zst"),
        downloader=_downloader(payload), runner=_ExtractingRunner(), target_dir=tmp_path / "ollama",
        which=lambda name: None,
    )
    assert not result.installed and "no zstd support" in result.detail


def test_the_linux_archive_uses_tar_when_there_is_no_zstd_binary(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    _no_python_zstd(monkeypatch)
    monkeypatch.setattr(local_models.shutil, "which", lambda name: "/usr/bin/tar" if name == "tar" else None)
    archive = tmp_path / "archive.tar.zst"
    archive.write_bytes(b"not really zstd")
    target = tmp_path / "ollama"
    runner = _ExtractingRunner()
    assert local_models.extract_archive(archive, target, runner=runner) == "tar --zstd"
    assert runner.calls[0][0] == "tar" and "--zstd" in runner.calls[0]


def test_macos_brew_installs_and_a_missing_brew_refuses() -> None:
    plan = local_models.install_plan(
        platform="macos", which=lambda name: "/opt/homebrew/bin/brew" if name == "brew" else None
    )
    runner = _FakeRunner(0)
    assert local_models.install_runtime(plan, runner=runner, which=lambda name: None).installed
    assert runner.calls == [["brew", "install", "ollama"]]

    refused = local_models.install_plan(platform="macos", which=lambda name: None)
    result = local_models.install_runtime(refused)
    assert not result.installed and "no pinned checksum" in result.detail


# --- the download helper -------------------------------------------------------------------------------------------

def test_the_download_is_verified_and_deleted_on_a_mismatch(tmp_path: Path) -> None:
    payload = b"the installer"
    target = tmp_path / "OllamaSetup.exe"
    path = local_models.download_asset(
        SETUP_URL, target, expected_sha256=hashlib.sha256(payload).hexdigest(),
        opener=_FakeOpener(payload, SETUP_URL),
    )
    assert path == target and target.read_bytes() == payload

    with pytest.raises(local_models.LocalModelError, match="not the pinned"):
        local_models.download_asset(
            SETUP_URL, tmp_path / "bad.exe", expected_sha256="0" * 64, opener=_FakeOpener(payload, SETUP_URL)
        )
    assert not (tmp_path / "bad.exe").exists()
    assert list(tmp_path.glob(".download-*")) == []


def test_the_download_refuses_a_url_outside_github(tmp_path: Path) -> None:
    for url in ("http://github.com/x", "https://example.com/x", "https://github.com.evil.test/x"):
        with pytest.raises(local_models.LocalModelError, match="HTTPS on github.com"):
            local_models.download_asset(url, tmp_path / "x", expected_sha256="0" * 64)


def test_the_download_refuses_more_than_the_cap(tmp_path: Path) -> None:
    payload = b"0123456789"
    with pytest.raises(local_models.LocalModelError, match="larger than"):
        local_models.download_asset(
            SETUP_URL, tmp_path / "x", expected_sha256=hashlib.sha256(payload).hexdigest(), max_bytes=4,
            opener=_FakeOpener(payload, SETUP_URL),
        )


def test_a_redirect_outside_github_is_refused() -> None:
    handler = local_models._DownloadRedirectHandler()
    request = urllib.request.Request(SETUP_URL)
    with pytest.raises(local_models.LocalModelError, match="redirects outside"):
        handler.redirect_request(request, None, 302, "Found", {}, "https://example.com/x")
    allowed = handler.redirect_request(
        request, None, 302, "Found", {}, "https://objects.githubusercontent.com/x"
    )
    assert allowed is not None and allowed.full_url == "https://objects.githubusercontent.com/x"


def test_a_download_that_ends_outside_github_is_refused(tmp_path: Path) -> None:
    payload = b"the installer"
    with pytest.raises(local_models.LocalModelError, match="ended outside"):
        local_models.download_asset(
            SETUP_URL, tmp_path / "x", expected_sha256=hashlib.sha256(payload).hexdigest(),
            opener=_FakeOpener(payload, "https://example.com/x"),
        )
    assert not (tmp_path / "x").exists()
    assert list(tmp_path.glob(".download-*")) == []


def test_a_download_without_a_pinned_checksum_is_refused(tmp_path: Path) -> None:
    with pytest.raises(local_models.LocalModelError, match="no pinned checksum"):
        local_models.download_asset(SETUP_URL, tmp_path / "x", expected_sha256="")
    assert not (tmp_path / "x").exists()


# --- the pull and the verification ---------------------------------------------------------------------------------

def test_the_pull_is_verified_against_the_pinned_digest() -> None:
    api = FakeOllama(models=[{"name": NOMIC.ref, "digest": NOMIC.digest, "size": NOMIC.size_bytes}])
    ok, reason = local_models.pull_model(BASE_URL, NOMIC, http=api)
    assert ok and reason == ""
    ok, reason = local_models.verify_model(BASE_URL, NOMIC, http=api)
    assert ok and reason == ""


def test_a_moved_digest_refuses_the_model() -> None:
    api = FakeOllama(models=[{"name": NOMIC.ref, "digest": "f" * 64}])
    ok, reason = local_models.verify_model(BASE_URL, NOMIC, http=api)
    assert not ok and "not the pinned" in reason


def test_a_model_that_is_not_pulled_is_refused() -> None:
    ok, reason = local_models.verify_model(BASE_URL, NOMIC, http=FakeOllama(models=[]))
    assert not ok and "is not pulled" in reason


def test_a_failed_pull_gives_the_reason() -> None:
    ok, reason = local_models.pull_model(BASE_URL, NOMIC, http=FakeOllama(pull_status=500))
    assert not ok and "failed" in reason


def test_a_pull_that_answers_200_with_an_error_is_a_failure() -> None:
    api = FakeOllama(pull_body={"error": "model requires more system memory (5.0 GiB) than is available"})
    ok, reason = local_models.pull_model(BASE_URL, NOMIC, http=api)
    assert not ok and "more system memory" in reason


# --- the fallback reasons ------------------------------------------------------------------------------------------

def test_the_fallback_reasons() -> None:
    provider, reason = local_models.local_provider(runtime=_absent())
    assert provider is None and reason == local_models.RUNTIME_MISSING_REASON

    provider, reason = local_models.local_provider(runtime=_present(), total_memory=1_000_000, free_disk=10 ** 12)
    assert provider is None and reason == local_models.NO_MODEL_FITS_REASON

    moved = FakeOllama(models=[{"name": NOMIC.ref, "digest": "0" * 64}])
    provider, reason = local_models.local_provider(
        runtime=_present(), http=moved, total_memory=3 * GIB, free_disk=10 ** 12
    )
    assert provider is None and "not the pinned" in reason

    ready = FakeOllama(models=[{"name": NOMIC.ref, "digest": NOMIC.digest}])
    provider, reason = local_models.local_provider(
        runtime=_present(), http=ready, total_memory=3 * GIB, free_disk=10 ** 12
    )
    assert reason == "" and provider is not None
    assert provider.name == "ollama"
    assert provider.model == f"{NOMIC.ref}@{NOMIC.digest}"


def test_the_choice_falls_back_to_deterministic_with_the_reason() -> None:
    provider, notice = similarity.provider_for_choice("local", runtime=_absent())
    assert provider.name == "deterministic"
    assert notice == local_models.RUNTIME_MISSING_REASON


def test_the_recorded_model_is_used_after_the_free_disk_shrank(tmp_path: Path) -> None:
    """Pulling the model consumes its own size, so the free disk after the pull is not the one that chose it."""
    db = _db(tmp_path)
    api = FakeOllama(models=[{"name": NOMIC.ref, "digest": NOMIC.digest}])
    with connect(db) as conn:
        embedding_settings.write_model_ref(conn, f"{NOMIC.ref}@{NOMIC.digest}")
        conn.commit()
        provider, reason = local_models.local_provider(
            conn=conn, runtime=_present(), http=api, total_memory=3 * GIB, free_disk=1
        )
    assert reason == "" and provider is not None
    assert provider.model == f"{NOMIC.ref}@{NOMIC.digest}"


def test_without_a_recorded_model_a_shrunk_free_disk_fits_nothing(tmp_path: Path) -> None:
    db = _db(tmp_path)
    api = FakeOllama(models=[{"name": NOMIC.ref, "digest": NOMIC.digest}])
    with connect(db) as conn:
        provider, reason = local_models.local_provider(
            conn=conn, runtime=_present(), http=api, total_memory=3 * GIB, free_disk=1
        )
    assert provider is None and reason == local_models.NO_MODEL_FITS_REASON


def test_a_recorded_model_that_is_gone_is_refused(tmp_path: Path) -> None:
    db = _db(tmp_path)
    with connect(db) as conn:
        embedding_settings.write_model_ref(conn, f"{NOMIC.ref}@{NOMIC.digest}")
        conn.commit()
        provider, reason = local_models.local_provider(
            conn=conn, runtime=_present(), http=FakeOllama(models=[]), total_memory=3 * GIB, free_disk=10 ** 12
        )
    assert provider is None and "is not pulled" in reason


def test_a_stale_record_is_ignored() -> None:
    assert local_models.model_from_record(f"{NOMIC.ref}@{NOMIC.digest}") is NOMIC
    assert local_models.model_from_record(f"{NOMIC.ref}@{'0' * 64}") is None
    assert local_models.model_from_record("unknown:latest@abc") is None
    assert local_models.model_from_record("") is None


# --- the provider --------------------------------------------------------------------------------------------------

def test_the_provider_embeds_in_batches_and_compares_by_cosine() -> None:
    api = FakeOllama(models=[{"name": NOMIC.ref, "digest": NOMIC.digest}])
    provider = similarity.OllamaEmbeddingProvider(NOMIC, BASE_URL, http=api, batch_size=2)
    vectors = provider.embed(["a", "b", "c"])
    assert len(vectors) == 3 and api.embed_calls == 2
    assert provider.name == "ollama" and provider.uses_cache is True
    assert provider.threshold == similarity.MERGE_THRESHOLD_LOCAL
    assert provider.model == f"{NOMIC.ref}@{NOMIC.digest}"
    assert provider.similarity("a", "b") == pytest.approx(1.0)


def test_the_provider_degrades_to_no_match_when_the_api_fails() -> None:
    provider = similarity.OllamaEmbeddingProvider(NOMIC, BASE_URL, http=FakeOllama(answering=False))
    assert provider.embed(["a"]) == [[]]
    assert "did not embed" in provider.last_error
    assert provider.similarity("a", "b") == 0.0


def test_a_nan_coordinate_never_scores_a_match() -> None:
    """``min(1.0, float('nan'))`` is 1.0 in Python: a NaN that reached the arithmetic would merge two findings."""
    assert similarity.cosine_similarity([1.0, float("nan")], [1.0, 0.0]) == 0.0
    assert similarity.cosine_similarity([1.0, 0.0], [float("inf"), 0.0]) == 0.0
    assert similarity.cosine_similarity([1.0, 0.0], [1.0]) == 0.0
    assert similarity.cosine_similarity([1.0, 0.0], [1.0, 0.0]) == pytest.approx(1.0)


def test_the_provider_refuses_a_nan_embedding() -> None:
    api = FakeOllama(embeddings=lambda texts: [[1.0, float("nan")] for _ in texts])
    provider = similarity.OllamaEmbeddingProvider(NOMIC, BASE_URL, http=api)
    assert provider.embed(["a"]) == [[]]
    assert "finite" in provider.last_error
    assert provider.similarity("a", "b") == 0.0


def test_the_provider_refuses_embeddings_of_different_dimensions() -> None:
    api = FakeOllama(
        embeddings=lambda texts: [[1.0, 0.0] if index == 0 else [1.0, 0.0, 0.0] for index, _ in enumerate(texts)]
    )
    provider = similarity.OllamaEmbeddingProvider(NOMIC, BASE_URL, http=api)
    assert provider.embed(["a", "b"]) == [[], []]
    assert "different dimensions" in provider.last_error


def test_the_provider_refuses_an_embedding_that_is_not_a_list() -> None:
    api = FakeOllama(embeddings=lambda texts: ["not a vector" for _ in texts])
    provider = similarity.OllamaEmbeddingProvider(NOMIC, BASE_URL, http=api)
    assert provider.embed(["a"]) == [[]]
    assert "finite numbers" in provider.last_error


def test_the_provider_refuses_a_non_loopback_base_url() -> None:
    with pytest.raises(ValueError, match="loopback"):
        similarity.OllamaEmbeddingProvider(NOMIC, "http://10.0.0.5:11434")


def test_the_provider_uses_the_cache_and_a_model_change_misses(tmp_path: Path) -> None:
    db = _db(tmp_path)
    api = FakeOllama(models=[{"name": NOMIC.ref, "digest": NOMIC.digest}])
    provider = similarity.OllamaEmbeddingProvider(NOMIC, BASE_URL, http=api)
    other = similarity.OllamaEmbeddingProvider(local_models.REGISTRY[3], BASE_URL, http=api)
    with connect(db) as conn:
        first = similarity.embed_with_cache(conn, provider, ["alpha", "beta"])
        conn.commit()
        assert api.embed_calls == 1
        second = similarity.embed_with_cache(conn, provider, ["alpha", "beta"])
        assert second == first
        assert api.embed_calls == 1  # the cache answered: no second embed
        # A model change is a different key, so the cache misses and the provider is asked again.
        third = similarity.embed_with_cache(conn, other, ["alpha", "beta"])
        assert third == first
        assert api.embed_calls == 2
        conn.commit()
        rows = [dict(row) for row in conn.execute("SELECT * FROM embedding_cache")]
    assert {row["model"] for row in rows} == {provider.model, other.model}
    assert {row["provider"] for row in rows} == {"ollama"}
    # The cache stores the vector, never the text.
    stored = "\n".join(str(row["vector_json"]) for row in rows)
    assert "alpha" not in stored and "beta" not in stored


def test_an_empty_vector_is_never_cached(tmp_path: Path) -> None:
    db = _db(tmp_path)
    provider = similarity.OllamaEmbeddingProvider(NOMIC, BASE_URL, http=FakeOllama(answering=False))
    with connect(db) as conn:
        assert similarity.embed_with_cache(conn, provider, ["alpha"]) == [[]]
        conn.commit()
        assert conn.execute("SELECT COUNT(*) FROM embedding_cache").fetchone()[0] == 0


# --- the threshold calibration -------------------------------------------------------------------------------------

def _vector(cosine: float) -> list[float]:
    """A unit vector whose cosine with ``[1, 0, 0]`` is ``cosine``."""
    return [cosine, math.sqrt(max(0.0, 1.0 - cosine ** 2)), 0.0]


class _LabelProvider(similarity.SimilarityProvider):
    """A fake local model: each text's vector is chosen so the cosine of a pair is its label.

    The markers are matched against the finding text, so a test can label a pair without a model.
    """

    name = "ollama"
    model = "fake@digest"
    uses_cache = True
    threshold = similarity.MERGE_THRESHOLD_LOCAL

    def __init__(self, markers: dict[str, list[float]], default: list[float]) -> None:
        self.markers = markers
        self.default = default

    def _vector(self, text: str) -> list[float]:
        for marker, vector in self.markers.items():
            if marker in text:
                return vector
        return self.default

    def embed(self, texts: list[str]) -> list[list[float]]:
        return [self._vector(text) for text in texts]

    def similarity(self, left: str, right: str) -> float:
        return similarity.cosine_similarity(self._vector(left), self._vector(right))


# The same defect, written two ways: the local provider must score these above the threshold.
SAME_DEFECT_PAIRS: tuple[tuple[str, str], ...] = (
    ("same one: command injection", "same two: command injection"),
    ("same three: permissions", "same four: permissions"),
)
# Two different defects of one file: the local provider must score these below the threshold.
DISTINCT_PAIRS: tuple[tuple[str, str], ...] = (
    ("same one: command injection", "distinct one: retry loop"),
    ("same three: permissions", "distinct two: retry loop"),
)


def _label_provider() -> _LabelProvider:
    return _LabelProvider(
        {
            "same one": [1.0, 0.0, 0.0],
            "same two": _vector(0.95),
            "same three": [0.0, 1.0, 0.0],
            "same four": [0.0, 0.95, math.sqrt(1.0 - 0.95 ** 2)],
            "distinct one": [0.55, 0.0, math.sqrt(1.0 - 0.55 ** 2)],
            "distinct two": [0.0, 0.55, math.sqrt(1.0 - 0.55 ** 2)],
        },
        default=[0.0, 0.0, 1.0],
    )


def test_the_local_threshold_sits_between_the_two_sets() -> None:
    provider = _label_provider()
    merging = [provider.similarity(left, right) for left, right in SAME_DEFECT_PAIRS]
    distinct = [provider.similarity(left, right) for left, right in DISTINCT_PAIRS]
    assert min(merging) >= similarity.MERGE_THRESHOLD_LOCAL + 0.05, min(merging)
    assert max(distinct) <= similarity.MERGE_THRESHOLD_LOCAL - 0.05, max(distinct)


def test_the_local_threshold_decides_a_drift_pair() -> None:
    provider = _label_provider()
    same = {
        "finding_id": "F-1", "title": "same one: command injection", "check_id": "SEC-INJECTION",
        "file_path": "src/app.py", "line_start": 4, "line_end": 5, "run_id": "RUN-1", "evidence_class": "E2",
    }
    drifted = dict(same, finding_id="F-2", title="same two: command injection", run_id="RUN-2")
    distinct = dict(same, finding_id="F-3", title="distinct one: retry loop", run_id="RUN-2")
    assert finding_merge.match_method(same, drifted, provider=provider) == "fingerprint_drift"
    assert finding_merge.match_method(same, distinct, provider=provider) is None


# --- end to end ----------------------------------------------------------------------------------------------------

def test_the_local_provider_merges_end_to_end(tmp_path: Path) -> None:
    """`merge_run_findings` gets its vectors through the local provider and the cache, with no other change."""
    from test_finding_merge import PROJECT_KEY, RUN2, _add_run, _insert_finding, _seed

    db_path, repo = _seed(tmp_path)
    api = FakeOllama(models=[{"name": NOMIC.ref, "digest": NOMIC.digest}])
    provider = similarity.OllamaEmbeddingProvider(NOMIC, BASE_URL, http=api)
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-OLD", fingerprint="fp-old",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        _add_run(conn, RUN2)
        _insert_finding(
            conn, finding_id="F-NEW", fingerprint="fp-new",
            title="The retry loop swallows every exception", check_id="BUG-ERRORS",
            file_path="src/app.py", line_start=4, line_end=5, run_id=RUN2,
        )
        conn.commit()
        result = finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN2, repo_path=repo, provider=provider
        )
        conn.commit()
        cached = [dict(row) for row in conn.execute("SELECT * FROM embedding_cache")]
    assert result["provider"] == "ollama"
    assert result["model"] == provider.model
    assert result["threshold"] == similarity.MERGE_THRESHOLD_LOCAL
    assert result["merged"] == [{"survivor": "F-OLD", "merged": "F-NEW", "method": "fingerprint_drift"}]
    assert len(cached) == 2 and {row["provider"] for row in cached} == {"ollama"}


def test_the_local_provider_does_not_merge_two_different_defects(tmp_path: Path) -> None:
    from test_finding_merge import PROJECT_KEY, RUN2, _add_run, _insert_finding, _seed

    db_path, repo = _seed(tmp_path)
    api = FakeOllama(
        models=[{"name": NOMIC.ref, "digest": NOMIC.digest}],
        embeddings=lambda texts: [
            [1.0, 0.0] if "command injection" in text.lower() else [0.0, 1.0] for text in texts
        ],
    )
    provider = similarity.OllamaEmbeddingProvider(NOMIC, BASE_URL, http=api)
    with connect(db_path) as conn:
        _insert_finding(
            conn, finding_id="F-OLD", fingerprint="fp-old",
            title="Command injection through shell=True in run()", check_id="SEC-INJECTION",
            file_path="src/app.py", line_start=4, line_end=5,
        )
        _add_run(conn, RUN2)
        _insert_finding(
            conn, finding_id="F-NEW", fingerprint="fp-new",
            title="The retry loop swallows every exception", check_id="BUG-ERRORS",
            file_path="src/app.py", line_start=4, line_end=5, run_id=RUN2,
        )
        conn.commit()
        result = finding_merge.merge_run_findings(
            conn, project_key=PROJECT_KEY, audit_run_id=RUN2, repo_path=repo, provider=provider
        )
        conn.commit()
    assert result["count"] == 0 and result["provider"] == "ollama"


# --- the consent ---------------------------------------------------------------------------------------------------

def test_nothing_downloads_before_the_answer(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The question states what a `yes` would fetch, and a `no` fetches nothing."""
    db = _cli(tmp_path, monkeypatch, ["embeddings", "set", "--json"])
    _tty(monkeypatch, "no")
    plan = local_models.install_plan(platform="windows", which=lambda name: None)
    monkeypatch.setattr(cli, "_local_consent_plan", lambda: (_absent(), plan, NOMIC))
    touched: list[str] = []
    monkeypatch.setattr(local_models, "download_asset", lambda *args, **kwargs: touched.append("download"))
    monkeypatch.setattr(local_models, "install_runtime", lambda *args, **kwargs: touched.append("install"))
    monkeypatch.setattr(local_models, "pull_model", lambda *args, **kwargs: touched.append("pull"))

    cli.main()

    captured = capsys.readouterr()
    document = json.loads(captured.out)
    assert document["choice"] == "deterministic"
    assert touched == []
    assert "A yes downloads:" in captured.err
    assert local_models.OLLAMA_SETUP_ASSET in captured.err
    assert SETUP_URL in captured.err
    assert NOMIC.ref in captured.err and str(NOMIC.size_bytes) in captured.err and NOMIC.license in captured.err
    assert "Nothing is downloaded before your answer." in captured.err
    with connect(db) as conn:
        assert embedding_settings.read_choice(conn) == "deterministic"


def test_a_yes_installs_then_pulls_and_verifies(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["embeddings", "set", "--json"])
    _tty(monkeypatch, "yes")
    plan = local_models.install_plan(platform="windows", which=lambda name: None)
    monkeypatch.setattr(cli, "_local_consent_plan", lambda: (_absent(), plan, NOMIC))
    events: list[tuple[str, str]] = []
    pulled: list[bool] = []
    monkeypatch.setattr(
        local_models, "install_runtime",
        lambda value, **kwargs: events.append(("install", value.kind))
        or local_models.InstallResult(True, value.kind, "installed"),
    )
    monkeypatch.setattr(local_models, "ensure_runtime", lambda **kwargs: _present())
    monkeypatch.setattr(
        local_models, "pull_model",
        lambda base_url, model, **kwargs: pulled.append(True)
        or events.append(("pull", model.ref)) or (True, ""),
    )

    def verify(base_url: str, model: Any, **kwargs: Any) -> tuple[bool, str]:
        # The check before the pull says "not installed"; the one after it passes.
        events.append(("verify", model.ref))
        return bool(pulled), ""

    monkeypatch.setattr(local_models, "verify_model", verify)
    provider = similarity.OllamaEmbeddingProvider(NOMIC, BASE_URL, http=FakeOllama())
    monkeypatch.setattr(local_models, "local_provider", lambda **kwargs: (provider, ""))

    cli.main()

    # The verification comes first, so an installed model is never pulled again; here it is missing, so it is.
    assert events == [("install", "installer"), ("verify", NOMIC.ref), ("pull", NOMIC.ref), ("verify", NOMIC.ref)]
    document = json.loads(capsys.readouterr().out)
    assert document["choice"] == "local"
    assert document["provider"] == "ollama"
    with connect(db) as conn:
        assert embedding_settings.read_choice(conn) == "local"


def test_a_failed_install_records_the_answer_and_says_why(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["embeddings", "set", "--json"])
    _tty(monkeypatch, "yes")
    plan = local_models.install_plan(platform="windows", which=lambda name: None)
    monkeypatch.setattr(cli, "_local_consent_plan", lambda: (_absent(), plan, NOMIC))
    monkeypatch.setattr(
        local_models, "install_runtime",
        lambda value, **kwargs: local_models.InstallResult(False, value.kind, "the installer exited 1"),
    )
    monkeypatch.setattr(local_models, "detect_runtime", lambda **kwargs: _absent())

    cli.main()

    captured = capsys.readouterr()
    document = json.loads(captured.out)
    assert document["choice"] == "local"
    assert document["provider"] == "deterministic"
    assert "the install failed" in captured.err
    # The specific failure is the document's reason and notice, also under `--json`.
    assert document["reason"] == "the install failed: the installer exited 1"
    assert document["notice"] == document["reason"]
    with connect(db) as conn:
        assert embedding_settings.read_choice(conn) == "local"


def test_a_stopped_api_is_started_and_nothing_is_installed(monkeypatch: pytest.MonkeyPatch) -> None:
    """An installed binary whose API is stopped is started, never installed again (ADR 0016 §4)."""
    executable = Path("/usr/local/bin/ollama")
    stopped = local_models.RuntimeStatus(
        False, BASE_URL, executable, None, False, local_models.RUNTIME_NOT_ANSWERING_REASON
    )
    monkeypatch.setattr(local_models, "detect_runtime", lambda **kwargs: stopped)
    monkeypatch.setattr(
        local_models, "install_plan", lambda **kwargs: pytest.fail("a stopped API must not plan an install")
    )
    monkeypatch.setattr(local_models, "choose_model", lambda memory, disk: NOMIC)

    runtime, plan, model = cli._local_consent_plan()
    assert runtime is stopped and plan is None and model is NOMIC

    events: list[str] = []
    monkeypatch.setattr(local_models, "install_runtime", lambda *args, **kwargs: events.append("install"))
    monkeypatch.setattr(local_models, "ensure_runtime", lambda **kwargs: events.append("start") or _present())
    monkeypatch.setattr(local_models, "pull_model", lambda *args, **kwargs: (True, ""))
    monkeypatch.setattr(local_models, "verify_model", lambda *args, **kwargs: (True, ""))
    assert cli._install_local(runtime=runtime, plan=plan, model=model) == ""
    assert events == ["start"]


def test_a_yes_starts_a_stopped_runtime_instead_of_installing(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The consent path of `embeddings set`: a `yes` starts the installed binary and never installs again."""
    db = _cli(tmp_path, monkeypatch, ["embeddings", "set", "--json"])
    _tty(monkeypatch, "yes")
    executable = Path("/usr/local/bin/ollama")
    stopped = local_models.RuntimeStatus(
        False, BASE_URL, executable, None, False, local_models.RUNTIME_NOT_ANSWERING_REASON
    )
    monkeypatch.setattr(cli, "_local_consent_plan", lambda: (stopped, None, NOMIC))
    events: list[str] = []
    monkeypatch.setattr(local_models, "install_runtime", lambda *args, **kwargs: events.append("install"))
    monkeypatch.setattr(local_models, "ensure_runtime", lambda **kwargs: events.append("start") or _present())
    monkeypatch.setattr(local_models, "pull_model", lambda *args, **kwargs: (True, ""))
    monkeypatch.setattr(local_models, "verify_model", lambda *args, **kwargs: (True, ""))
    provider = similarity.OllamaEmbeddingProvider(NOMIC, BASE_URL, http=FakeOllama())
    monkeypatch.setattr(local_models, "local_provider", lambda **kwargs: (provider, ""))

    cli.main()

    assert events == ["start"]
    document = json.loads(capsys.readouterr().out)
    assert document["choice"] == "local" and document["provider"] == "ollama"
    with connect(db) as conn:
        assert embedding_settings.read_model_ref(conn) == f"{NOMIC.ref}@{NOMIC.digest}"


def test_a_non_loopback_host_refuses_before_anything_is_downloaded(monkeypatch: pytest.MonkeyPatch) -> None:
    refused = local_models.RuntimeStatus(
        False, "http://10.0.0.5:11434", None, None, False, local_models.NON_LOOPBACK_REASON, False
    )
    monkeypatch.setattr(local_models, "detect_runtime", lambda **kwargs: refused)
    monkeypatch.setattr(
        local_models, "install_plan", lambda **kwargs: pytest.fail("a non-loopback host must not plan an install")
    )
    monkeypatch.setattr(local_models, "choose_model", lambda memory, disk: NOMIC)

    runtime, plan, model = cli._local_consent_plan()
    assert plan is None and model is NOMIC
    lines = local_models.consent_lines(plan, model, runtime=runtime)
    assert "nothing is installed" in lines[0] and "loopback" in lines[0]

    touched: list[str] = []
    monkeypatch.setattr(local_models, "install_runtime", lambda *args, **kwargs: touched.append("install"))
    monkeypatch.setattr(local_models, "ensure_runtime", lambda **kwargs: touched.append("start"))
    monkeypatch.setattr(local_models, "pull_model", lambda *args, **kwargs: touched.append("pull"))
    assert cli._install_local(runtime=runtime, plan=plan, model=model) == local_models.NON_LOOPBACK_REASON
    assert touched == []


def test_the_consent_text_names_a_started_runtime_not_a_download() -> None:
    executable = Path("/usr/local/bin/ollama")
    stopped = local_models.RuntimeStatus(
        False, BASE_URL, executable, None, False, local_models.RUNTIME_NOT_ANSWERING_REASON
    )
    lines = local_models.consent_lines(None, NOMIC, runtime=stopped)
    assert len(lines) == 2
    assert "ollama serve" in lines[0] and str(executable) in lines[0]
    assert local_models.OLLAMA_SETUP_ASSET not in lines[0] and "github.com" not in lines[0]
    assert NOMIC.ref in lines[1]


def test_the_consent_text_names_no_runtime_when_no_model_fits() -> None:
    plan = local_models.install_plan(platform="windows", which=lambda name: None)
    lines = local_models.consent_lines(plan, None, runtime=_absent())
    assert len(lines) == 1
    assert lines[0].startswith("the model: none fits")


def test_the_brew_consent_line_names_no_pinned_version() -> None:
    plan = local_models.install_plan(
        platform="macos", which=lambda name: "/opt/homebrew/bin/brew" if name == "brew" else None
    )
    lines = local_models.consent_lines(plan, NOMIC, runtime=_absent())
    assert "brew install ollama" in lines[0]
    assert "current Homebrew formula" in lines[0]
    assert local_models.OLLAMA_VERSION not in lines[0]


def test_the_brew_install_reports_no_pinned_version() -> None:
    plan = local_models.install_plan(
        platform="macos", which=lambda name: "/opt/homebrew/bin/brew" if name == "brew" else None
    )
    result = local_models.install_runtime(plan, runner=_FakeRunner(0), which=lambda name: None)
    assert result.installed and "current Homebrew formula" in result.detail
    assert local_models.OLLAMA_VERSION not in result.detail


def test_the_embedding_question_installs_and_records_the_verified_model(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    """The consent path runs the install, the pull and the verification, and records the verified model.

    It is `embeddings set`'s question (ADR 0016 §4). `setup` no longer asks it: the first start offers no download,
    and uses a local model that is already there.
    """
    db = _cli(tmp_path, monkeypatch, [])
    monkeypatch.setattr(cli, "JSON_MODE", True)  # the wizard's prompts stay on stderr, as under `--json`
    _tty(monkeypatch, "yes")
    plan = local_models.install_plan(platform="windows", which=lambda name: None)
    monkeypatch.setattr(cli, "_local_consent_plan", lambda: (_absent(), plan, NOMIC))
    events: list[tuple[str, str]] = []
    monkeypatch.setattr(
        local_models, "install_runtime",
        lambda value, **kwargs: events.append(("install", value.kind))
        or local_models.InstallResult(True, value.kind, "installed"),
    )
    monkeypatch.setattr(local_models, "ensure_runtime", lambda **kwargs: _present())
    pulled: list[bool] = []
    monkeypatch.setattr(
        local_models, "pull_model",
        lambda base_url, model, **kwargs: pulled.append(True)
        or events.append(("pull", model.ref)) or (True, ""),
    )

    def verify(base_url: str, model: Any, **kwargs: Any) -> tuple[bool, str]:
        events.append(("verify", model.ref))
        return bool(pulled), ""

    monkeypatch.setattr(local_models, "verify_model", verify)
    provider = similarity.OllamaEmbeddingProvider(NOMIC, BASE_URL, http=FakeOllama())
    monkeypatch.setattr(local_models, "local_provider", lambda **kwargs: (provider, ""))

    document = cli._embedding_question(heading="EMBEDDING PROVIDER", strict=False)

    assert events == [("install", "installer"), ("verify", NOMIC.ref), ("pull", NOMIC.ref), ("verify", NOMIC.ref)]
    assert document["choice"] == "local" and document["provider"] == "ollama"
    assert "EMBEDDING PROVIDER" in capsys.readouterr().err
    with connect(db) as conn:
        assert embedding_settings.read_choice(conn) == "local"
        assert embedding_settings.read_model_ref(conn) == f"{NOMIC.ref}@{NOMIC.digest}"


def test_the_advisor_role_installs_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["embeddings", "set"])
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    touched: list[str] = []
    monkeypatch.setattr(local_models, "install_runtime", lambda *args, **kwargs: touched.append("install"))
    monkeypatch.setattr(local_models, "download_asset", lambda *args, **kwargs: touched.append("download"))
    with pytest.raises(NeedsHuman, match="human-only"):
        cli.main()
    assert touched == []


def test_no_terminal_installs_nothing(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["embeddings", "set"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    touched: list[str] = []
    monkeypatch.setattr(local_models, "install_runtime", lambda *args, **kwargs: touched.append("install"))
    monkeypatch.setattr(local_models, "download_asset", lambda *args, **kwargs: touched.append("download"))
    with pytest.raises(NeedsHuman, match="interactive terminal"):
        cli.main()
    assert touched == []


def test_embeddings_show_prints_the_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    db = _cli(tmp_path, monkeypatch, ["embeddings", "show", "--json"])
    with connect(db) as conn:
        embedding_settings.write_choice(conn, "local")
        conn.commit()
    monkeypatch.setattr(local_models, "detect_runtime", lambda **kwargs: _absent())

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["choice"] == "local"
    assert document["provider"] == "deterministic"
    assert document["reason"] == local_models.RUNTIME_MISSING_REASON
    assert document["notice"] == local_models.RUNTIME_MISSING_REASON



def test_cosine_similarity_never_scores_an_overflow() -> None:
    from agi_maestro import similarity

    assert similarity.cosine_similarity([1e200, -1e200], [-1e200, 1e200]) == 0.0
