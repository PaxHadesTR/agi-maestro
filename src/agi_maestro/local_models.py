"""The local embedding model: the pinned registry, the runtime, the install and the pull (ADR 0016 §4).

The human answers one question, once: "For your data's safety, shall a small local model do this?" A ``yes`` is the
consent for everything this module does, and nothing here runs before that answer. This module owns the four steps
that follow it:

1. **The registry.** :data:`REGISTRY` is a pinned table of embedding models (name, tag, size, license, manifest
   digest, memory estimate, quality rank). :func:`choose_model` picks the best-ranked candidate whose memory estimate
   fits in half the machine's RAM and whose download fits the free disk with a margin; when none fits, matching stays
   deterministic and says why. The memory estimate is ours, not the registry's: three times the download size, at
   least 1 GB, and it is labelled an estimate wherever it is shown.
2. **The runtime.** Ollama is present when an ``ollama`` binary is on ``PATH`` (or at the platform's default install
   path) and/or its API answers on ``http://127.0.0.1:11434``. Only loopback is accepted, through the Ollama
   backend's own :func:`agi_maestro.backends.ollama.parse_ollama_host`. A binary whose API does not answer is started
   with ``ollama serve``, detached and without a console window, and given up to
   :data:`OLLAMA_SERVE_WAIT_SECONDS` to come up.
3. **The install**, only when no runtime is present and only without administrator rights: ``winget`` or the
   official Inno Setup installer on Windows, the versioned ``ollama-linux-amd64.tar.zst`` archive into a user-local
   directory on Linux (never the remote install script), and Homebrew on macOS. Every download goes through
   :func:`download_asset`: HTTPS only, no redirect outside ``github.com``/``objects.githubusercontent.com``, a size
   cap, and the pinned sha256 checked before the file is used and the file deleted on a mismatch. An asset without a
   pinned checksum is refused with "no pinned checksum" rather than trusted from a checksum fetched at run time.
4. **The pull and the verification.** ``POST /api/pull``, then ``GET /api/tags``: the pulled model's manifest digest
   must equal the pinned one. A mismatch removes nothing of the user's, refuses the model and falls back with the
   reason.

:func:`local_provider` is the one entry point :mod:`agi_maestro.similarity` calls: it returns the provider when the
runtime and a verified model are present, and ``(None, reason)`` otherwise, so the caller falls back to the
deterministic method and shows the reason. The model it uses is the one the consent path recorded after a verified
pull (``name:tag@digest``), so a free disk that shrank after the pull never makes it choose a model that was never
pulled. It never installs, pulls or starts anything: those are the consent path's steps, and a read-only ``status``
must not have side effects.
"""

from __future__ import annotations

import hashlib
import json
import os
import shutil
import subprocess
import tarfile
import tempfile
import time
import urllib.error
import urllib.parse
import urllib.request
from collections.abc import Callable, Mapping
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from agi_maestro import osplatform, paths, redaction

# --- the pinned release -------------------------------------------------------------------------------------------

OLLAMA_VERSION = "0.40.21"
OLLAMA_RELEASE_BASE = f"https://github.com/ollama/ollama/releases/download/v{OLLAMA_VERSION}"
OLLAMA_SETUP_ASSET = "OllamaSetup.exe"
OLLAMA_LINUX_ASSET = "ollama-linux-amd64.tar.zst"
OLLAMA_DARWIN_ZIP = "Ollama-darwin.zip"
OLLAMA_DARWIN_TGZ = "ollama-darwin.tgz"

# The only checksums this program trusts: the values published in the release's `sha256sum.txt`, pinned here. An
# asset that is not in this table is refused ("no pinned checksum"), never verified against a checksum downloaded at
# run time: a checksum that travels with the file it checks proves nothing.
PINNED_SHA256: dict[str, str] = {
    OLLAMA_SETUP_ASSET: "613c3d713a2b2e40a24782a96a36748260e147c847d7be2d38a1666752db5cd2",
    OLLAMA_LINUX_ASSET: "cd138f8e33433ad7d5c227859e7dc04f6333e69fb1ad1729da5d972602064d7b",
}

# The winget package of the same release: the publisher is Ollama, and `--scope user` keeps it out of Program Files.
WINGET_ID = "Ollama.Ollama"
WINGET_ARGV: tuple[str, ...] = (
    "winget", "install", "--id", WINGET_ID, "--version", OLLAMA_VERSION, "--exact", "--silent",
    "--accept-package-agreements", "--accept-source-agreements", "--scope", "user",
)
# The official installer is an Inno Setup installer: `/VERYSILENT /NORESTART` installs for the current user without a
# wizard and without rebooting. Documented in docs/matching.md.
INSTALLER_ARGV: tuple[str, ...] = ("/VERYSILENT", "/NORESTART")
BREW_ARGV: tuple[str, ...] = ("brew", "install", "ollama")

# One download helper for every asset: HTTPS only, these hosts only, and never more than this many bytes.
ALLOWED_DOWNLOAD_HOSTS: frozenset[str] = frozenset({"github.com", "objects.githubusercontent.com"})
DOWNLOAD_MAX_BYTES = 4 * 1024 ** 3
DOWNLOAD_TIMEOUT_SECONDS = 300.0
INSTALL_TIMEOUT_SECONDS = 900.0
EXTRACT_TIMEOUT_SECONDS = 600.0

# The install kinds a plan can name.
INSTALL_WINGET = "winget"
INSTALL_INSTALLER = "installer"
INSTALL_ARCHIVE = "archive"
INSTALL_BREW = "brew"
INSTALL_NONE = "none"

# --- the registry -------------------------------------------------------------------------------------------------

# The memory estimate is ours, and it is an estimate: the registry publishes no memory need, so the program assumes
# three times the download size, and never less than 1 GB.
MEMORY_MULTIPLIER = 3
MIN_MEMORY_BYTES = 1_000_000_000
# The free disk a download needs: its own size plus a quarter of it, so the extraction and the model's own layers fit.
DISK_MARGIN = 1.25


@dataclass(frozen=True)
class LocalModel:
    """One pinned embedding model: what it is called, what it costs and how good it is (ADR 0016 §4)."""

    name: str
    tag: str
    size_bytes: int
    license: str
    digest: str
    rank: int

    @property
    def ref(self) -> str:
        """``name:tag``, the reference the Ollama API takes."""
        return f"{self.name}:{self.tag}"

    @property
    def memory_estimate_bytes(self) -> int:
        """The conservative memory estimate: three times the download, at least 1 GB (an estimate, not a fact)."""
        return max(MEMORY_MULTIPLIER * int(self.size_bytes), MIN_MEMORY_BYTES)

    @property
    def disk_need_bytes(self) -> int:
        """The free disk the download needs, with :data:`DISK_MARGIN` of headroom."""
        return int(int(self.size_bytes) * DISK_MARGIN)


# The pinned candidates, best quality first. The rank is ours and documented as ours: bge-m3 > mxbai-embed-large >
# nomic-embed-text > granite-embedding > all-minilm. The manifest digest is the sha256 of the manifest body from
# `registry.ollama.ai/v2/library/<name>/manifests/<tag>`; a `:latest` digest can move upstream, which is why the pull
# is verified against it and a mismatch refuses the model.
REGISTRY: tuple[LocalModel, ...] = (
    LocalModel(
        name="bge-m3", tag="567m", size_bytes=1157672605, license="MIT", rank=1,
        digest="7907646426070047a77226ac3e684fbbe8410524f7b4a74d02837e43f2146bab",
    ),
    LocalModel(
        name="mxbai-embed-large", tag="335m", size_bytes=669615493, license="Apache-2.0", rank=2,
        digest="468836162de7f81e041c43663fedbbba921dcea9b9fefea135685a39b2d83dd8",
    ),
    LocalModel(
        name="nomic-embed-text", tag="latest", size_bytes=274302450, license="Apache-2.0", rank=3,
        digest="0a109f422b47e3a30ba2b10eca18548e944e8a23073ee3f3e947efcf3c45e59f",
    ),
    LocalModel(
        name="granite-embedding", tag="30m", size_bytes=62534804, license="Apache-2.0", rank=4,
        digest="eb4c533ba6f7983afdc681a327251a34667340567bb160adfde1a3e07c468ec7",
    ),
    LocalModel(
        name="all-minilm", tag="22m", size_bytes=45960996, license="Apache-2.0", rank=5,
        digest="1b226e2802dbb772b5fc32a58f103ca1804ef7501331012de126ab22f67475ef",
    ),
)


def model_by_ref(ref: str) -> LocalModel | None:
    """The pinned model a ``name:tag`` reference names, or ``None`` when the registry does not know it."""
    wanted = str(ref or "").strip().lower()
    if not wanted:
        return None
    for model in REGISTRY:
        if model.ref.lower() == wanted:
            return model
    return None


def choose_model(total_memory_bytes: int | None, free_disk_bytes: int | None) -> LocalModel | None:
    """The best-ranked pinned model this machine can hold, or ``None`` when none fits (ADR 0016 §4).

    A candidate fits when its memory estimate is at most half the machine's RAM and its download plus
    :data:`DISK_MARGIN` fits the free disk. An unreadable memory or disk figure is not a guess: it is ``None``, and
    the caller falls back to the deterministic method with the reason.
    """
    try:
        memory = int(total_memory_bytes) if total_memory_bytes is not None else 0
        disk = int(free_disk_bytes) if free_disk_bytes is not None else 0
    except (TypeError, ValueError):
        return None
    if memory <= 0 or disk <= 0:
        return None
    budget = memory // 2
    for model in sorted(REGISTRY, key=lambda item: item.rank):
        if model.memory_estimate_bytes <= budget and model.disk_need_bytes <= disk:
            return model
    return None


def free_disk_bytes(path: Path | str | None = None) -> int | None:
    """The free bytes of the volume that holds ``path``, or ``None`` when it cannot be read."""
    target = Path(path) if path is not None else paths.app_home()
    while not target.exists() and target != target.parent:
        target = target.parent
    try:
        return int(shutil.disk_usage(target).free)
    except OSError:
        return None


# --- the runtime --------------------------------------------------------------------------------------------------

OLLAMA_BASE_URL = "http://127.0.0.1:11434"
OLLAMA_SERVE_WAIT_SECONDS = 20.0
PROBE_TIMEOUT_SECONDS = 2.0
PULL_TIMEOUT_SECONDS = 1800.0

RUNTIME_MISSING_REASON = "Ollama is not installed: no `ollama` on PATH and no API on 127.0.0.1:11434"
RUNTIME_NOT_ANSWERING_REASON = "Ollama is installed but its API is not answering on 127.0.0.1:11434"
NON_LOOPBACK_REASON = "the Ollama API must be on loopback; a non-loopback OLLAMA_HOST is not allowed"
NO_MODEL_FITS_REASON = (
    "no pinned embedding model fits this machine's memory and free disk (the estimate is three times the download, "
    "at least 1 GB, and half the RAM)"
)

HttpFn = Callable[[str, str, dict[str, Any] | None, float], tuple[int, Any, str]]
RunnerFn = Callable[[list[str], float], tuple[int, str, str]]
WhichFn = Callable[[str], str | None]


class LocalModelError(RuntimeError):
    """A download, an install, a pull or a verification that cannot go on; the message is the reason shown."""


def default_http(method: str, url: str, body: dict[str, Any] | None, timeout: float) -> tuple[int, Any, str]:
    """The loopback HTTP call the runtime, the pull and the verification use: no proxy, JSON in and out."""
    data = json.dumps(body).encode("utf-8") if body is not None else None
    headers = {"Accept": "application/json"}
    if body is not None:
        headers["Content-Type"] = "application/json"
    request = urllib.request.Request(url, data=data, headers=headers, method=method)
    try:
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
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


def default_runner(argv: list[str], timeout: float) -> tuple[int, str, str]:
    """Run one platform tool (``winget``, ``brew``, the installer, ``zstd``, ``tar``) without a console window."""
    proc = subprocess.run(
        argv,
        capture_output=True,
        text=True,
        timeout=timeout,
        encoding="utf-8",
        errors="replace",
        stdin=subprocess.DEVNULL,
        **osplatform.no_window_kwargs(),
    )
    return int(proc.returncode), proc.stdout or "", proc.stderr or ""


def _call(http: HttpFn, method: str, url: str, body: dict[str, Any] | None,
          timeout: float) -> tuple[int, Any, str]:
    """One HTTP call, with a transport failure turned into status 0 and its reason."""
    try:
        return http(method, url, body, timeout)
    except Exception as exc:  # noqa: BLE001 - a transport failure is a status 0, never a crash
        return 0, None, redaction.sanitize_exception(exc)


def _run(runner: RunnerFn, argv: list[str], timeout: float) -> tuple[int, str, str]:
    """One platform tool, with a failure to start it turned into a non-zero exit and its reason."""
    try:
        return runner(argv, timeout)
    except (OSError, subprocess.TimeoutExpired) as exc:
        return 1, "", redaction.sanitize_exception(exc)


def _first_line(text: str) -> str:
    """The first non-empty line of a tool's output, redacted and short, for a one-line reason."""
    for line in str(text or "").splitlines():
        if line.strip():
            return redaction.redact_text(line.strip())[:200]
    return ""


def _version_of(data: Any) -> str | None:
    """The version ``/api/version`` reports, or ``None`` when the answer does not carry one."""
    if not isinstance(data, dict):
        return None
    raw = data.get("version")
    return raw.strip() if isinstance(raw, str) and raw.strip() else None


def _resolve_base_url(env: Mapping[str, str] | None = None) -> tuple[str, bool, str]:
    """The loopback base URL, whether it is loopback, and the reason when it is not (the backend's own parser)."""
    from agi_maestro.backends.ollama import parse_ollama_host

    source = os.environ if env is None else env
    base_url, is_loopback, note = parse_ollama_host(source.get("OLLAMA_HOST"))
    return base_url, is_loopback, note or ""


def find_executable(which: WhichFn | None = None, env: Mapping[str, str] | None = None) -> Path | None:
    """The ``ollama`` binary: on ``PATH`` first, then at the platform's default install path.

    ``which`` is the PATH seam: ``None`` means :func:`shutil.which`, resolved here rather than bound as a default, so
    a test that replaces ``shutil.which`` is never bypassed by a default argument.
    """
    lookup = which or shutil.which
    try:
        found = lookup("ollama")
    except Exception:  # noqa: BLE001 - a broken PATH lookup is "not found"
        found = None
    if found:
        return Path(found)
    for candidate in paths.ollama_default_executables(env):
        try:
            if candidate.is_file():
                return candidate
        except OSError:
            continue
    return None


@dataclass(frozen=True)
class RuntimeStatus:
    """What the runtime detection found: whether the API answers, where the binary is, and why not."""

    present: bool
    base_url: str = OLLAMA_BASE_URL
    executable: Path | None = None
    version: str | None = None
    started: bool = False
    reason: str = ""
    loopback: bool = True

    @property
    def startable(self) -> bool:
        """Whether an installed binary can be started: present but not answering, on a loopback host."""
        return not self.present and self.loopback and self.executable is not None


def _serve_log_path(home: Path | None = None) -> Path:
    """Where ``ollama serve`` writes its output: the program's own log directory."""
    return paths.logs_dir(home or paths.app_home()) / "ollama.log"


def _spawn_serve(command: list[str], *, env: Mapping[str, str] | None, home: Path | None) -> Any:
    """Start ``ollama serve`` detached, without a console window, its output in the log directory."""
    log_path = _serve_log_path(home)
    log_path.parent.mkdir(parents=True, exist_ok=True)
    with open(log_path, "ab") as log:
        return osplatform.spawn_detached(
            command,
            env=dict(os.environ if env is None else env),
            stdout=log,
            log_path=log_path,
            app_home=home or paths.app_home(),
        )


def detect_runtime(
    *,
    which: WhichFn | None = None,
    http: HttpFn | None = None,
    env: Mapping[str, str] | None = None,
    start: bool = False,
    wait_seconds: float = OLLAMA_SERVE_WAIT_SECONDS,
    sleep: Callable[[float], None] = time.sleep,
    spawn: Callable[[list[str]], Any] | None = None,
    home: Path | None = None,
) -> RuntimeStatus:
    """Whether Ollama is present, and why not when it is not (ADR 0016 §4).

    The API answering on the loopback base URL is the test; the binary is what can be started when it does not
    answer. ``start`` is off by default, so a read-only caller (``status``, a finalization) never starts a process:
    only the consent path of ``embeddings set``/``setup`` passes ``start=True``. ``wait_seconds=0`` probes once.
    """
    call = http or default_http
    lookup = which or shutil.which
    base_url, is_loopback, note = _resolve_base_url(env)
    if not is_loopback:
        return RuntimeStatus(False, base_url, None, None, False, note or NON_LOOPBACK_REASON, False)
    status, data, _ = _call(call, "GET", f"{base_url}/api/version", None, PROBE_TIMEOUT_SECONDS)
    if status == 200:
        return RuntimeStatus(True, base_url, find_executable(lookup, env), _version_of(data), False, "")
    executable = find_executable(lookup, env)
    if executable is None:
        return RuntimeStatus(False, base_url, None, None, False, RUNTIME_MISSING_REASON)
    if not start:
        return RuntimeStatus(False, base_url, executable, None, False, RUNTIME_NOT_ANSWERING_REASON)
    command = [str(executable), "serve"]
    try:
        if spawn is not None:
            spawn(command)
        else:
            _spawn_serve(command, env=env, home=home)
    except Exception as exc:  # noqa: BLE001 - a runtime that cannot start is a reason, not a crash
        return RuntimeStatus(
            False, base_url, executable, None, False,
            f"Ollama could not be started: {redaction.sanitize_exception(exc)}",
        )
    deadline = time.monotonic() + max(0.0, float(wait_seconds))
    while True:
        status, data, _ = _call(call, "GET", f"{base_url}/api/version", None, PROBE_TIMEOUT_SECONDS)
        if status == 200:
            return RuntimeStatus(True, base_url, executable, _version_of(data), True, "")
        if time.monotonic() >= deadline:
            break
        sleep(0.5)
    return RuntimeStatus(False, base_url, executable, None, True, RUNTIME_NOT_ANSWERING_REASON)


def ensure_runtime(**kwargs: Any) -> RuntimeStatus:
    """The runtime detection of the consent path: start ``ollama serve`` when the binary exists but the API does not."""
    kwargs["start"] = True
    return detect_runtime(**kwargs)


# --- the install --------------------------------------------------------------------------------------------------

MACOS_NO_CHECKSUM_REASON = (
    f"no pinned checksum for {OLLAMA_DARWIN_ZIP}/{OLLAMA_DARWIN_TGZ}, so nothing is downloaded here: install Ollama "
    "from https://ollama.com/download/mac (the official app) or with Homebrew (`brew install ollama`), then run "
    "`agimaestro embeddings set` again"
)
LINUX_ARCH_REASON = (
    f"no pinned checksum for this machine's Ollama archive: only {OLLAMA_LINUX_ASSET} (amd64) is pinned, so nothing "
    "is downloaded here"
)


@dataclass(frozen=True)
class InstallPlan:
    """What a ``yes`` would install, before anything is downloaded (ADR 0016 §4)."""

    kind: str
    platform: str
    asset: str = ""
    url: str = ""
    sha256: str = ""
    size_bytes: int | None = None
    argv: tuple[str, ...] = ()
    reason: str = ""

    @property
    def downloads(self) -> bool:
        """Whether the plan downloads a file (the installer or the archive) rather than running a package manager."""
        return self.kind in (INSTALL_INSTALLER, INSTALL_ARCHIVE)


@dataclass(frozen=True)
class InstallResult:
    """What the install did: whether it worked, how, and where the binary is when it can be told."""

    installed: bool
    kind: str
    detail: str
    executable: Path | None = None


def _asset_url(asset: str) -> str:
    """The release asset's URL: the pinned version's own download path, never a "latest" redirect."""
    return f"{OLLAMA_RELEASE_BASE}/{asset}"


def install_plan(
    *,
    platform: str | None = None,
    which: WhichFn | None = None,
    env: Mapping[str, str] | None = None,
    machine: str | None = None,
) -> InstallPlan:
    """How this platform would install Ollama, or why it refuses (ADR 0016 §4).

    Windows prefers ``winget`` and falls back to the official installer; Linux takes the pinned amd64 archive into a
    user-local directory and refuses on any other architecture; macOS uses Homebrew and otherwise refuses, pointing
    at the official app, because no macOS asset has a pinned checksum here.
    """
    lookup = which or shutil.which
    name = platform or osplatform.platform_name()
    if name == "windows":
        try:
            has_winget = bool(lookup("winget"))
        except Exception:  # noqa: BLE001 - a broken PATH lookup is "not found"
            has_winget = False
        if has_winget:
            return InstallPlan(INSTALL_WINGET, name, argv=WINGET_ARGV)
        return InstallPlan(
            INSTALL_INSTALLER, name, asset=OLLAMA_SETUP_ASSET, url=_asset_url(OLLAMA_SETUP_ASSET),
            sha256=PINNED_SHA256[OLLAMA_SETUP_ASSET],
        )
    if name == "macos":
        try:
            has_brew = bool(lookup("brew"))
        except Exception:  # noqa: BLE001 - a broken PATH lookup is "not found"
            has_brew = False
        if has_brew:
            return InstallPlan(INSTALL_BREW, name, argv=BREW_ARGV)
        return InstallPlan(INSTALL_NONE, name, reason=MACOS_NO_CHECKSUM_REASON)
    arch = (machine if machine is not None else osplatform.machine_arch()).strip().lower()
    if arch not in ("x86_64", "amd64"):
        return InstallPlan(INSTALL_NONE, name, reason=LINUX_ARCH_REASON)
    return InstallPlan(
        INSTALL_ARCHIVE, name, asset=OLLAMA_LINUX_ASSET, url=_asset_url(OLLAMA_LINUX_ASSET),
        sha256=PINNED_SHA256[OLLAMA_LINUX_ASSET],
    )


class _DownloadRedirectHandler(urllib.request.HTTPRedirectHandler):
    """Refuse a redirect that leaves HTTPS or the two hosts a GitHub release download may use."""

    def redirect_request(
        self,
        req: urllib.request.Request,
        fp: Any,
        code: int,
        msg: str,
        headers: Any,
        newurl: str,
    ) -> urllib.request.Request | None:
        if not allowed_download_url(str(newurl)):
            raise LocalModelError(f"the download redirects outside github.com: {newurl!r}")
        return super().redirect_request(req, fp, code, msg, headers, newurl)


def download_opener() -> urllib.request.OpenerDirector:
    """The opener every download uses: HTTPS only, redirects included. Tests replace it and never download."""
    return urllib.request.build_opener(_DownloadRedirectHandler)


def allowed_download_url(url: str) -> bool:
    """Whether a URL is one this program downloads from: HTTPS on ``github.com`` or its release CDN."""
    try:
        parsed = urllib.parse.urlparse(str(url or ""))
    except ValueError:
        return False
    if (parsed.scheme or "").lower() != "https":
        return False
    return (parsed.hostname or "").lower() in ALLOWED_DOWNLOAD_HOSTS


def download_asset(
    url: str,
    target: Path | str,
    *,
    expected_sha256: str,
    max_bytes: int = DOWNLOAD_MAX_BYTES,
    opener: Any = None,
) -> Path:
    """Download one pinned asset, verify its sha256 and only then put it at ``target`` (ADR 0016 §4).

    HTTPS only, no redirect outside :data:`ALLOWED_DOWNLOAD_HOSTS`, a size cap, and the bytes go to a temporary file
    in the target's own directory. A mismatch deletes the temporary file and raises :class:`LocalModelError`, so a
    wrong or truncated download never reaches the installer or the extractor.
    """
    if not allowed_download_url(url):
        raise LocalModelError(f"the download URL must be HTTPS on github.com, not {url!r}")
    expected = str(expected_sha256 or "").strip().lower()
    if not expected:
        raise LocalModelError("no pinned checksum for this download")
    destination = Path(target)
    destination.parent.mkdir(parents=True, exist_ok=True)
    handle, temporary = tempfile.mkstemp(prefix=".download-", suffix=destination.suffix, dir=str(destination.parent))
    os.close(handle)
    temporary_path = Path(temporary)
    digest = hashlib.sha256()
    written = 0
    try:
        request = urllib.request.Request(url, headers={"User-Agent": "agi-maestro"})
        with (opener or download_opener()).open(request, timeout=DOWNLOAD_TIMEOUT_SECONDS) as response:
            final = str(response.geturl() or url)
            if not allowed_download_url(final):
                raise LocalModelError(f"the download ended outside github.com: {final!r}")
            with temporary_path.open("wb") as out:
                while True:
                    chunk = response.read(1024 * 1024)
                    if not chunk:
                        break
                    written += len(chunk)
                    if written > max_bytes:
                        raise LocalModelError(f"the download is larger than {max_bytes} bytes")
                    digest.update(chunk)
                    out.write(chunk)
        actual = digest.hexdigest()
        if actual != expected:
            raise LocalModelError(
                f"the downloaded {destination.name} has sha256 {actual}, not the pinned {expected}"
            )
        os.replace(temporary_path, destination)
        return destination
    finally:
        if temporary_path.exists():
            temporary_path.unlink(missing_ok=True)


def python_zstd() -> Any | None:
    """The stdlib ``compression.zstd`` module when this Python has it, else ``None``.

    It is a function, not a module-level import, so the extraction path is selectable in a test: a Python without
    ``compression.zstd`` and a Python with it must both be exercised without depending on the interpreter that runs
    the suite.
    """
    try:
        from compression import zstd  # type: ignore[import-not-found]
    except ImportError:
        return None
    return zstd


def _zstd_errors(zstd: Any) -> tuple[type[BaseException], ...]:
    """The exceptions a zstd decompression raises: ``OSError``/``ValueError`` and the module's own error class."""
    errors: tuple[type[BaseException], ...] = (OSError, ValueError)
    error = getattr(zstd, "ZstdError", None)
    if isinstance(error, type) and issubclass(error, BaseException):
        errors = (*errors, error)
    return errors


def _member_parts(name: str) -> tuple[str, ...] | None:
    """The path parts of a tar member, or ``None`` when it is absolute or climbs out with ``..``.

    An empty tuple is the archive root itself (a ``./`` directory entry), which is allowed; a name that is empty or
    absolute is not.
    """
    text = str(name or "").replace("\\", "/")
    if not text or text.startswith("/") or (len(text) > 1 and text[1] == ":"):
        return None
    parts = tuple(part for part in text.split("/") if part not in ("", "."))
    if any(part == ".." for part in parts):
        return None
    return parts


def _link_parts(parts: tuple[str, ...], link: str) -> tuple[str, ...] | None:
    """The archive path a link points at, or ``None`` when it leaves the archive root."""
    text = str(link or "").replace("\\", "/")
    if not text or text.startswith("/") or (len(text) > 1 and text[1] == ":"):
        return None
    stack = list(parts[:-1])
    for part in text.split("/"):
        if part in ("", "."):
            continue
        if part == "..":
            if not stack:
                return None
            stack.pop()
            continue
        stack.append(part)
    return tuple(stack)


def _check_member(member: tarfile.TarInfo) -> None:
    """Refuse a member whose path or link would escape the extraction directory, whatever the Python version."""
    parts = _member_parts(member.name)
    if parts is None or (not parts and not member.isdir()):
        raise LocalModelError(f"the archive contains an unsafe path: {member.name!r}")
    if member.issym():
        if _link_parts(parts, member.linkname) is None:
            raise LocalModelError(
                f"the archive contains a link outside it: {member.name!r} -> {member.linkname!r}"
            )
    elif member.islnk() and not _member_parts(member.linkname):
        # A hard link must name a file inside the archive: outside it (None) or the root itself (()) is refused.
        raise LocalModelError(f"the archive contains a link outside it: {member.name!r} -> {member.linkname!r}")
    if member.isdev() or member.isfifo():
        raise LocalModelError(f"the archive contains a device or FIFO: {member.name!r}")


def _extract_member(archive: tarfile.TarFile, member: tarfile.TarInfo, target: Path) -> None:
    """Extract one already-validated member, with the extraction filter when this Python has one."""
    try:
        archive.extract(member, target, filter="data")
    except TypeError:  # Python before 3.12 has no extraction filter; the member was validated above
        archive.extract(member, target)


def _extract_tar(tar_path: Path, target: Path) -> None:
    """Extract a tar archive into ``target``, refusing entries that would escape it."""
    try:
        with tarfile.open(tar_path, "r:") as archive:
            members = archive.getmembers()
            for member in members:
                _check_member(member)
            for member in members:
                _extract_member(archive, member, target)
    except LocalModelError:
        raise
    except (OSError, tarfile.TarError) as exc:
        raise LocalModelError(f"the archive could not be extracted: {redaction.sanitize_exception(exc)}") from exc


def _extract_tar_stream(fileobj: Any, target: Path) -> None:
    """Extract a tar stream into ``target``, validating each member before it is written.

    ``mode="r|"`` reads the archive as it arrives, so a multi-GB ``.tar.zst`` is never decompressed to a second file
    on disk: the members are validated one by one, because a stream cannot be read twice.
    """
    try:
        with tarfile.open(fileobj=fileobj, mode="r|") as archive:
            for member in archive:
                _check_member(member)
                _extract_member(archive, member, target)
    except LocalModelError:
        raise
    except (OSError, tarfile.TarError) as exc:
        raise LocalModelError(f"the archive could not be extracted: {redaction.sanitize_exception(exc)}") from exc


def _temporary_tar(destination: Path) -> Path:
    """A throw-away path for an uncompressed tar, on the destination's own volume, removed by the caller."""
    try:
        handle, name = tempfile.mkstemp(prefix=".extract-", suffix=".tar", dir=str(destination.parent))
    except OSError as exc:
        raise LocalModelError(
            f"the archive could not be extracted: {redaction.sanitize_exception(exc)}"
        ) from exc
    os.close(handle)
    return Path(name)


def extract_archive(
    archive: Path | str,
    target: Path | str,
    *,
    runner: RunnerFn | None = None,
    which: WhichFn | None = None,
) -> str:
    """Extract the pinned ``.tar.zst`` into ``target`` and say how (ADR 0016 §4).

    Python's ``compression.zstd`` (3.14+) is used when it exists; otherwise the ``zstd`` binary, then ``tar --zstd``.
    With none of the three the extraction refuses with the reason, and nothing is installed. The Python path streams
    the archive through :func:`tarfile.open` with ``mode="r|"``, so no uncompressed copy is ever written; the ``zstd``
    binary path decompresses into a temporary file on the destination's volume and removes it whatever happens.
    """
    run = runner or default_runner
    lookup = which or shutil.which
    source = Path(archive)
    destination = Path(target)
    try:
        destination.mkdir(parents=True, exist_ok=True)
    except OSError as exc:
        raise LocalModelError(f"the archive could not be extracted: {redaction.sanitize_exception(exc)}") from exc
    zstd = python_zstd()
    if zstd is not None:
        errors = _zstd_errors(zstd)
        try:
            with zstd.open(source, "rb") as compressed:
                _extract_tar_stream(compressed, destination)
        except LocalModelError:
            raise
        except errors as exc:
            raise LocalModelError(
                f"the archive could not be decompressed: {redaction.sanitize_exception(exc)}"
            ) from exc
        return "compression.zstd"
    if lookup("zstd"):
        tar_path = _temporary_tar(destination)
        try:
            code, out, err = _run(
                run, ["zstd", "-d", "-f", str(source), "-o", str(tar_path)], EXTRACT_TIMEOUT_SECONDS
            )
            if code != 0:
                raise LocalModelError(f"zstd exited {code}: {_first_line(err or out)}")
            _extract_tar(tar_path, destination)
        finally:
            tar_path.unlink(missing_ok=True)
        return "zstd"
    if lookup("tar"):
        code, out, err = _run(
            run, ["tar", "--zstd", "-xf", str(source), "-C", str(destination)], EXTRACT_TIMEOUT_SECONDS
        )
        if code != 0:
            raise LocalModelError(f"tar exited {code}: {_first_line(err or out)}")
        return "tar --zstd"
    raise LocalModelError(
        "no zstd support: this Python has no compression.zstd, and neither the zstd nor the tar binary is on PATH"
    )


def _fetch(plan: InstallPlan, work: Path, downloader: Callable[..., Path] | None) -> Path:
    """Download the plan's asset into ``work``, through the one helper, with its pinned checksum."""
    if not plan.sha256:
        raise LocalModelError(f"no pinned checksum for {plan.asset or plan.kind}")
    fetch = downloader or download_asset
    target = work / plan.asset
    try:
        return Path(fetch(plan.url, target, expected_sha256=plan.sha256, max_bytes=DOWNLOAD_MAX_BYTES))
    except LocalModelError:
        raise
    except Exception as exc:  # noqa: BLE001 - a downloader that fails is a reason, not a crash
        raise LocalModelError(f"the download of {plan.asset} failed: {redaction.sanitize_exception(exc)}") from exc


def install_runtime(
    plan: InstallPlan,
    *,
    downloader: Callable[..., Path] | None = None,
    runner: RunnerFn | None = None,
    target_dir: Path | str | None = None,
    env: Mapping[str, str] | None = None,
    which: WhichFn | None = None,
) -> InstallResult:
    """Install Ollama the way the plan says, without administrator rights (ADR 0016 §4).

    ``downloader``, ``runner`` and ``which`` are the seams a test replaces: no test downloads, installs or runs a
    package manager. A refusal (no pinned checksum, no zstd) is an :class:`InstallResult` with ``installed=False``
    and the reason, never an exception, so the caller records the answer and falls back with the reason.
    """
    run = runner or default_runner
    lookup = which or shutil.which
    if plan.kind == INSTALL_NONE:
        return InstallResult(False, plan.kind, plan.reason)
    if plan.kind in (INSTALL_WINGET, INSTALL_BREW):
        code, out, err = _run(run, list(plan.argv), INSTALL_TIMEOUT_SECONDS)
        if code != 0:
            return InstallResult(False, plan.kind, f"{plan.argv[0]} exited {code}: {_first_line(err or out)}")
        # Homebrew installs its current formula, which is not the pinned version: the detail names no version there.
        detail = (
            f"{plan.argv[0]} installed Ollama (the current Homebrew formula)"
            if plan.kind == INSTALL_BREW
            else f"{plan.argv[0]} installed Ollama {OLLAMA_VERSION}"
        )
        return InstallResult(True, plan.kind, detail, find_executable(lookup, env))
    work = Path(tempfile.mkdtemp(prefix="agi-maestro-ollama-"))
    try:
        try:
            archive = _fetch(plan, work, downloader)
        except LocalModelError as exc:
            return InstallResult(False, plan.kind, str(exc))
        if plan.kind == INSTALL_INSTALLER:
            code, out, err = _run(run, [str(archive), *INSTALLER_ARGV], INSTALL_TIMEOUT_SECONDS)
            if code != 0:
                return InstallResult(False, plan.kind, f"the installer exited {code}: {_first_line(err or out)}")
            return InstallResult(
                True, plan.kind, f"the installer installed Ollama {OLLAMA_VERSION}", find_executable(lookup, env)
            )
        destination = Path(target_dir) if target_dir is not None else paths.ollama_install_dir(env)
        try:
            how = extract_archive(archive, destination, runner=run, which=lookup)
        except LocalModelError as exc:
            return InstallResult(False, plan.kind, str(exc))
        executable = destination / "bin" / "ollama"
        return InstallResult(
            True, plan.kind, f"extracted {plan.asset} into {destination} ({how})",
            executable if executable.is_file() else None,
        )
    finally:
        shutil.rmtree(work, ignore_errors=True)


# --- the pull and the verification --------------------------------------------------------------------------------

def pull_model(
    base_url: str,
    model: LocalModel,
    *,
    http: HttpFn | None = None,
    timeout: float = PULL_TIMEOUT_SECONDS,
) -> tuple[bool, str]:
    """Pull the chosen model through ``POST /api/pull``; ``(False, reason)`` when the pull fails.

    ``stream=false`` can answer HTTP 200 with an ``error`` field when the pull failed (not enough memory, a layer
    that could not be fetched), so a 200 is only a success when the body carries no error.
    """
    call = http or default_http
    status, data, err = _call(
        call, "POST", f"{str(base_url).rstrip('/')}/api/pull", {"model": model.ref, "stream": False}, timeout
    )
    if status != 200:
        return False, f"the pull of {model.ref} failed: {err or f'HTTP {status}'}"
    error = data.get("error") if isinstance(data, Mapping) else None
    if isinstance(error, str) and error.strip():
        return False, f"the pull of {model.ref} failed: {redaction.redact_text(error.strip())[:200]}"
    return True, ""


def _tag_names(item: Mapping[str, Any]) -> set[str]:
    """Every name one ``/api/tags`` entry answers to, lowercased (``name`` and ``model``)."""
    names: set[str] = set()
    for key in ("name", "model"):
        raw = item.get(key)
        if isinstance(raw, str) and raw.strip():
            names.add(raw.strip().lower())
    return names


def verify_model(
    base_url: str,
    model: LocalModel,
    *,
    http: HttpFn | None = None,
    timeout: float = PROBE_TIMEOUT_SECONDS,
) -> tuple[bool, str]:
    """Whether the pulled model's manifest digest equals the pinned one (ADR 0016 §4).

    A ``:latest`` digest can move upstream, so the pull is verified rather than trusted: a mismatch removes nothing
    of the user's, refuses the model and gives the reason the caller shows.
    """
    call = http or default_http
    status, data, err = _call(call, "GET", f"{str(base_url).rstrip('/')}/api/tags", None, timeout)
    if status != 200:
        return False, f"the Ollama API did not list its models: {err or f'HTTP {status}'}"
    models = data.get("models") if isinstance(data, dict) else None
    if not isinstance(models, list):
        return False, "the Ollama API answered without a model list"
    wanted = model.ref.lower()
    for item in models:
        if not isinstance(item, Mapping):
            continue
        names = _tag_names(item)
        if wanted not in names and not (model.tag == "latest" and model.name.lower() in names):
            continue
        digest = str(item.get("digest") or "").strip().lower()
        if digest != model.digest:
            return False, (
                f"the pulled {model.ref} has manifest digest {digest or '(none)'}, not the pinned {model.digest}; "
                "refusing to use it"
            )
        return True, ""
    return False, f"{model.ref} is not pulled"


# --- the provider -------------------------------------------------------------------------------------------------

def model_from_record(value: str | None) -> LocalModel | None:
    """The pinned model a recorded ``name:tag@digest`` names, or ``None`` when it is unknown or stale."""
    text = str(value or "").strip()
    if "@" not in text:
        return None
    ref, _, digest = text.partition("@")
    model = model_by_ref(ref)
    if model is None or digest.strip().lower() != model.digest:
        return None
    return model


def recorded_model(conn: Any | None) -> LocalModel | None:
    """The model a verified pull recorded, when the registry still pins the same digest (ADR 0016 §4)."""
    if conn is None:
        return None
    from agi_maestro import embedding_settings

    return model_from_record(embedding_settings.read_model_ref(conn))


def local_provider(
    *,
    conn: Any | None = None,
    runtime: RuntimeStatus | None = None,
    http: HttpFn | None = None,
    env: Mapping[str, str] | None = None,
    which: WhichFn | None = None,
    total_memory: int | None = None,
    free_disk: int | None = None,
) -> tuple[Any, str]:
    """The local provider when the runtime and a verified model are present, else ``(None, reason)``.

    ``conn`` is the database the consent path recorded the verified model in: once a model is pulled and its digest
    verified, that record is what this function uses, so a free disk that shrank after the pull never makes it choose
    a smaller model that was never pulled. :func:`choose_model` runs only when no model was recorded; a recorded model
    that is gone or whose digest moved is the reason, because choosing again would only pick a model that was never
    pulled. Nothing is installed, pulled or started: a caller that only reads the choice must not have side effects.
    """
    status = runtime if runtime is not None else detect_runtime(which=which, http=http, env=env)
    if not status.present:
        return None, status.reason or RUNTIME_MISSING_REASON
    recorded = recorded_model(conn)
    if recorded is not None:
        ok, reason = verify_model(status.base_url, recorded, http=http)
        if not ok:
            return None, reason
        from agi_maestro import similarity

        return similarity.OllamaEmbeddingProvider(recorded, status.base_url, http=http), ""
    memory = total_memory if total_memory is not None else osplatform.total_memory_bytes()
    disk = free_disk if free_disk is not None else free_disk_bytes(paths.app_home())
    model = choose_model(memory, disk)
    if model is None:
        return None, NO_MODEL_FITS_REASON
    ok, reason = verify_model(status.base_url, model, http=http)
    if not ok:
        return None, reason
    from agi_maestro import similarity

    return similarity.OllamaEmbeddingProvider(model, status.base_url, http=http), ""


def _runtime_consent_line(plan: InstallPlan | None, runtime: RuntimeStatus | None) -> str:
    """The one runtime line of the consent text: what a ``yes`` starts, installs, or cannot install."""
    if runtime is not None and not runtime.loopback:
        return f"the local runtime: nothing is installed ({runtime.reason or NON_LOOPBACK_REASON})"
    if runtime is not None and runtime.present:
        return f"the local runtime: Ollama is already installed and answering on {runtime.base_url}"
    if runtime is not None and runtime.executable is not None:
        return (
            f"the local runtime: Ollama is already installed at {runtime.executable}; a yes starts `ollama serve`, "
            "nothing is downloaded"
        )
    if plan is None:
        return f"the local runtime: nothing is installed ({RUNTIME_MISSING_REASON})"
    if plan.kind == INSTALL_NONE:
        return f"the local runtime: nothing can be installed here ({plan.reason})"
    if plan.downloads:
        size = f"{plan.size_bytes} bytes" if plan.size_bytes else "size not published"
        return f"the local runtime: Ollama {OLLAMA_VERSION}, {plan.asset} ({size}) from {plan.url}"
    if plan.kind == INSTALL_BREW:
        return f"the local runtime: Ollama through `{' '.join(plan.argv)}` (the current Homebrew formula)"
    return f"the local runtime: Ollama {OLLAMA_VERSION} through `{' '.join(plan.argv)}`"


def consent_lines(
    plan: InstallPlan | None,
    model: LocalModel | None,
    *,
    runtime: RuntimeStatus | None = None,
) -> list[str]:
    """Exactly what a ``yes`` downloads, one line per item, before anything is downloaded (ADR 0016 §4).

    The runtime line appears only when a runtime will actually be installed or started: a model that does not fit
    aborts the consent path before anything is downloaded, so no runtime line is shown then. Homebrew installs its
    current formula, which is not the pinned version, so that line names no version.
    """
    lines: list[str] = []
    if model is not None:
        lines.append(_runtime_consent_line(plan, runtime))
        lines.append(
            f"the model: {model.ref} ({model.size_bytes} bytes, {model.license}) from the Ollama registry"
        )
    else:
        lines.append("the model: none fits this machine's memory and free disk, so matching stays deterministic")
    return lines
