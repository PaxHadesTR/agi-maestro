"""The browser's pinned assets: the wheels, the site volume and its manifest (ADR 0017 §2).

The official Playwright image ships Python 3.12 and the browsers, but **not** the ``playwright`` Python package
(verified live: 1.65.3's only dependency is ``greenlet``). The package therefore arrives as pinned wheels, and the
wheels reach the browser through a named volume, never through a bind mount:

- a wheel extracted on a Windows disk loses its executable bit, and Docker's ``--tmpfs`` is ``noexec``, so the
  Playwright Node.js driver cannot run from either. ``/tmp`` must stay ``noexec`` (never add ``exec``);
- ``tools pull --tool playwright`` extracts the platform's wheels into a host staging directory (zip members only: no
  absolute path, no ``..``, only regular files and directories; only the executable bit is kept), creates the named
  volume ``agimaestro-asset-playwright-py-<version>`` (labels ``agimaestro.keep=true`` and ``agimaestro.asset=...``)
  and populates it with one helper run of the pinned image;
- a manifest of every file's SHA-256, computed from the verified wheels' members, is kept in the program's cache.
  Before each ``UI-RUNTIME`` run a short read-only run of the same image hashes the volume's files and compares them
  with the manifest: a mismatch or a missing volume makes the check unavailable with the reason.

The holder container ``agimaestro-keep-playwright`` mounts the volume read-only, so a prune never removes it; a
holder of that name that mounts another volume, or none at all, is removed and created again. A pin change leaves the
older versioned volume behind, and the next ``tools pull --tool playwright`` removes it once nothing uses it.

Nothing here downloads anything: the download is :func:`agi_maestro.tool_runner.download_asset`, reached only from
``tools pull`` after the owner's consent.
"""

from __future__ import annotations

import hashlib
import json
import os
import stat
import zipfile
from pathlib import Path
from typing import Any, Mapping, Sequence

from agi_maestro import ci_check, paths, tool_runner
from agi_maestro.runtime_context.sandbox import DockerRunner

# The tool entry of `tools.json` the browser comes from (ADR 0017 §2).
PLAYWRIGHT_TOOL = "playwright"
# The named volume the wheels are extracted into, and the two labels it carries.
SITE_VOLUME_PREFIX = "agimaestro-asset-playwright-py-"
# The value of the volume's ``agimaestro.asset`` label: every version of the volume carries it, so a pull can find the
# older ones and remove them once nothing uses them.
SITE_ASSET_LABEL = "playwright-py"
LABEL_ASSET = "agimaestro.asset"
LABEL_KEEP = "agimaestro.keep"
# Where the browser container sees the site volume and the runner directory.
SITE_MOUNT = "/agimaestro-site"
RUNNER_DIR = "/agimaestro"
RUNNER_NAME = "ui_runner.py"
AXE_NAME = "axe.min.js"
# The manifest of the volume's files, kept next to the wheels in the program's cache.
MANIFEST_NAME = "site-manifest.json"
# The fixed script that populates the volume: no repository input, no shell of the repository's.
POPULATE_SCRIPT = (
    "cp -R /src/. /dst/ && chmod -R a+rX /dst && chmod 755 /dst/playwright/driver/node"
)
# The fixed stdlib snippet that hashes the volume's files, passed by argv (`python -c <snippet> <root>`).
HASH_SCRIPT = (
    "import hashlib,json,os,sys\n"
    "root=sys.argv[1]\n"
    "out={}\n"
    "for base,dirs,files in os.walk(root):\n"
    "    for name in sorted(files):\n"
    "        path=os.path.join(base,name)\n"
    "        rel=os.path.relpath(path,root).replace(os.sep,'/')\n"
    "        h=hashlib.sha256()\n"
    "        with open(path,'rb') as handle:\n"
    "            for chunk in iter(lambda: handle.read(1048576), b''):\n"
    "                h.update(chunk)\n"
    "        out[rel]=h.hexdigest()\n"
    "print(json.dumps(out,sort_keys=True))\n"
)
# The helper runs are short: they copy a few megabytes and hash them.
HELPER_TIMEOUT_SECONDS = 300
VOLUME_TIMEOUT_SECONDS = 60
# The Docker server architectures the wheels are pinned for, as `docker version --format {{.Server.Arch}}` says.
SERVER_ARCH_PLATFORMS: dict[str, str] = {"amd64": "linux/amd64", "arm64": "linux/arm64"}


class UiAssetError(RuntimeError):
    """A pinned asset cannot be extracted, populated or verified; the message is the reason."""

    def __init__(self, reason: str) -> None:
        super().__init__(reason)
        self.reason = str(reason)


# --- the pins ---------------------------------------------------------------------------------------------------------

def playwright_spec() -> Any:
    """The ``playwright`` entry of ``tools.json``; a missing or malformed one is a :class:`UiAssetError`."""
    try:
        spec = tool_runner.load_tools().get(PLAYWRIGHT_TOOL)
    except tool_runner.ToolConfigError as exc:
        raise UiAssetError(f"the browser image is not pinned: {exc}") from exc
    if spec is None:
        raise UiAssetError("the browser image is not pinned in tools.json")
    return spec


def site_volume_name(spec: Any) -> str:
    """``agimaestro-asset-playwright-py-<version>``: the named volume the wheels live in."""
    return f"{SITE_VOLUME_PREFIX}{spec.version}"


def axe_asset(spec: Any) -> Any:
    """The ``axe-core`` file asset of the browser's entry."""
    for asset in spec.assets:
        if asset.kind == tool_runner.ASSET_FILE:
            return asset
    raise UiAssetError("the browser's axe-core asset is not pinned in tools.json")


def wheel_assets(spec: Any, platform: str) -> list[Any]:
    """The wheels pinned for one Docker server platform, in ``tools.json`` order."""
    wheels = [asset for asset in spec.assets if asset.kind == tool_runner.ASSET_WHEEL]
    selected = [asset for asset in wheels if asset.platform == platform]
    if not selected:
        raise UiAssetError(f"no wheel is pinned for {platform}")
    return selected


def platform_for_arch(arch: str) -> str:
    """``amd64``/``arm64`` as the asset platform, or a :class:`UiAssetError` for anything else."""
    text = str(arch or "").strip().lower()
    platform = SERVER_ARCH_PLATFORMS.get(text)
    if platform is None:
        raise UiAssetError(
            f"the Docker server's architecture {arch!r} is not one the browser's wheels are pinned for "
            f"({', '.join(sorted(SERVER_ARCH_PLATFORMS))})"
        )
    return platform


def docker_platform(run: DockerRunner) -> str:
    """The Docker server's architecture as an asset platform, read with ``docker version --format {{.Server.Arch}}``."""
    completed = run(["version", "--format", "{{.Server.Arch}}"], 30.0)
    if completed.returncode != 0:
        raise UiAssetError("the Docker server's architecture cannot be read")
    return platform_for_arch(str(completed.stdout or ""))


# --- the manifest -----------------------------------------------------------------------------------------------------

def manifest_path(home: Path, spec: Any) -> Path:
    """``<home>/cache/assets/playwright-<version>/site-manifest.json``: the volume's file digests.

    It lives next to the wheels it was computed from, never next to the axe file: the manifest describes the site
    volume, and the wheels are what the volume is populated with.
    """
    wheels = [asset for asset in spec.assets if asset.kind == tool_runner.ASSET_WHEEL]
    anchor = wheels[0] if wheels else spec.assets[0]
    return tool_runner.asset_dir(Path(home), anchor) / MANIFEST_NAME


def save_manifest(home: Path, spec: Any, manifest: Mapping[str, str]) -> Path:
    """Write the volume's manifest into the program's cache, sorted so two runs write the same bytes."""
    target = manifest_path(Path(home), spec)
    target.parent.mkdir(parents=True, exist_ok=True)
    target.write_text(
        json.dumps(dict(sorted(manifest.items())), sort_keys=True, indent=0) + "\n", encoding="utf-8"
    )
    return target


def load_manifest(home: Path, spec: Any) -> dict[str, str]:
    """The stored manifest, or a :class:`UiAssetError` when it is missing or unreadable."""
    target = manifest_path(Path(home), spec)
    try:
        data = json.loads(target.read_text(encoding="utf-8"))
    except (OSError, ValueError) as exc:
        raise UiAssetError(
            "the browser's site volume has no manifest; run `agimaestro tools pull --tool playwright`"
        ) from exc
    if not isinstance(data, dict) or not data:
        raise UiAssetError(
            "the browser's site volume manifest is empty; run `agimaestro tools pull --tool playwright`"
        )
    return {str(key): str(value) for key, value in data.items()}


# --- the wheels -------------------------------------------------------------------------------------------------------

def _member_reason(name: str) -> str | None:
    """Why a zip member cannot be extracted, or ``None`` when it can.

    Only a relative path of plain components is accepted: an absolute one, a drive letter, a ``..`` component, a
    backslash or a control character would write outside the staging directory.
    """
    text = str(name or "")
    if not text:
        return "it is empty"
    if text.startswith("/") or text.startswith("\\"):
        return "it is absolute"
    if "\\" in text:
        return "it holds a backslash"
    if len(text) > 1 and text[1] == ":":
        return "it starts with a drive letter"
    if any(part == ".." for part in text.split("/")):
        return "it holds a '..' component"
    if any(ord(char) < 0x20 or ord(char) == 0x7F for char in text):
        return "it holds a control character"
    return None


def extract_wheels(wheels: Sequence[Path], dest: Path) -> dict[str, str]:
    """Extract the wheels into ``dest`` and return the manifest of every file's SHA-256.

    Zip members only: no absolute path, no ``..``, only regular files and directories. A member that is a link, a
    device or anything else is refused, and so is a member whose name escapes ``dest``. Only the executable bit is
    kept from the member's mode: the rest of the mode is the wheel's, not the host's.
    """
    root = Path(dest)
    root.mkdir(parents=True, exist_ok=True)
    manifest: dict[str, str] = {}
    for wheel in wheels:
        try:
            archive = zipfile.ZipFile(Path(wheel))
        except (OSError, zipfile.BadZipFile) as exc:
            raise UiAssetError(f"the wheel {Path(wheel).name} cannot be read: {exc}") from exc
        with archive:
            for info in archive.infolist():
                name = info.filename
                reason = _member_reason(name)
                if reason is not None:
                    raise UiAssetError(f"the wheel member {name!r} is refused: {reason}")
                target = root / name
                if info.is_dir():
                    target.mkdir(parents=True, exist_ok=True)
                    continue
                mode = (info.external_attr >> 16) & 0xFFFF
                kind = stat.S_IFMT(mode)
                if kind == stat.S_IFLNK:
                    raise UiAssetError(f"the wheel member {name!r} is a link")
                if kind not in (0, stat.S_IFREG):
                    # A wheel that carries a device, a socket or a directory entry as a file is not one to extract.
                    raise UiAssetError(f"the wheel member {name!r} is not a regular file")
                target.parent.mkdir(parents=True, exist_ok=True)
                try:
                    payload = archive.read(info)
                except (OSError, zipfile.BadZipFile, RuntimeError) as exc:
                    raise UiAssetError(f"the wheel member {name!r} cannot be read: {exc}") from exc
                target.write_bytes(payload)
                executable = bool(mode & 0o111)
                os.chmod(target, 0o755 if executable else 0o644)
                manifest[name] = hashlib.sha256(payload).hexdigest()
    if not manifest:
        raise UiAssetError("the wheels hold no file")
    return manifest


# --- the volume -------------------------------------------------------------------------------------------------------

def populate_argv(
    runtime: ci_check.DockerRuntime, image_id: str, staging: Path, volume: str
) -> list[str]:
    """The fixed helper run that copies the staging directory into the volume and fixes the driver's mode.

    The script is a constant: no repository input reaches it, the network is off, every capability is dropped and the
    container is read-only. ``--user 0`` is needed because the volume is root-owned when Docker creates it.
    """
    return [
        "run", "--rm", "--pull", "never",
        "--network", "none",
        "--cap-drop=ALL",
        "--security-opt", "no-new-privileges:true",
        "--read-only",
        "--user", "0",
        "-v", f"{runtime.path(Path(staging))}:/src:ro",
        "-v", f"{volume}:/dst",
        "--entrypoint", "sh",
        image_id,
        "-c", POPULATE_SCRIPT,
    ]


def verify_argv(runtime: ci_check.DockerRuntime, image_id: str, volume: str) -> list[str]:
    """The read-only helper run that hashes the volume's files with a fixed stdlib snippet.

    No repository is mounted, the network is off, every capability is dropped and the volume is read-only: the run
    can only read what the populate step wrote.
    """
    return [
        "run", "--rm", "--pull", "never",
        "--network", "none",
        "--cap-drop=ALL",
        "--security-opt", "no-new-privileges:true",
        "--read-only",
        "--user", "0",
        "-v", f"{volume}:{SITE_MOUNT}:ro",
        "--entrypoint", "python",
        image_id,
        "-c", HASH_SCRIPT,
        SITE_MOUNT,
    ]


def parse_hashes(text: str) -> dict[str, str]:
    """The JSON object the hash snippet prints, or a :class:`UiAssetError` when it is not one."""
    try:
        data = json.loads(str(text or "").strip() or "{}")
    except ValueError as exc:
        raise UiAssetError(f"the site volume's file list cannot be read: {exc}") from exc
    if not isinstance(data, dict):
        raise UiAssetError("the site volume's file list is not a JSON object")
    return {str(key): str(value) for key, value in data.items()}


def manifest_difference(expected: Mapping[str, str], found: Mapping[str, str]) -> str | None:
    """Why the volume does not match the manifest, or ``None`` when it does.

    A missing file, an extra file and a changed digest are all a mismatch: the volume is the browser's Python library
    and its driver, so anything else in it is not what the owner consented to.
    """
    missing = sorted(set(expected) - set(found))
    extra = sorted(set(found) - set(expected))
    changed = sorted(key for key in set(expected) & set(found) if expected[key] != found[key])
    if not (missing or extra or changed):
        return None
    parts: list[str] = []
    if missing:
        parts.append(f"{len(missing)} file(s) missing (first: {missing[0]})")
    if extra:
        parts.append(f"{len(extra)} unexpected file(s) (first: {extra[0]})")
    if changed:
        parts.append(f"{len(changed)} file(s) changed (first: {changed[0]})")
    return "; ".join(parts)


def verify_volume(
    run: DockerRunner,
    runtime: ci_check.DockerRuntime,
    image_id: str,
    volume: str,
    expected: Mapping[str, str],
) -> None:
    """Hash the volume's files with the pinned image and compare them with the manifest.

    A missing volume, a helper run that fails and a mismatch are all a :class:`UiAssetError` with the reason, raised
    before the browser container is started.
    """
    completed = run(verify_argv(runtime, image_id, volume), HELPER_TIMEOUT_SECONDS)
    if completed.returncode != 0:
        stderr = str(completed.stderr or "").strip().splitlines()
        detail = f": {stderr[0][:200]}" if stderr else ""
        raise UiAssetError(
            f"the browser's site volume {volume} cannot be read{detail}; "
            "run `agimaestro tools pull --tool playwright`"
        )
    found = parse_hashes(str(completed.stdout or ""))
    if not found:
        raise UiAssetError(
            f"the browser's site volume {volume} is empty; run `agimaestro tools pull --tool playwright`"
        )
    difference = manifest_difference(expected, found)
    if difference is not None:
        raise UiAssetError(
            f"the browser's site volume {volume} does not match its manifest ({difference}); "
            "run `agimaestro tools pull --tool playwright`"
        )


def volume_exists(run: DockerRunner, volume: str) -> bool:
    """Whether the named volume exists, read with ``docker volume inspect`` (never created here)."""
    completed = run(["volume", "inspect", "--format", "{{.Name}}", volume], VOLUME_TIMEOUT_SECONDS)
    return completed.returncode == 0 and str(completed.stdout or "").strip() == volume


def create_volume(run: DockerRunner, volume: str) -> None:
    """Create the named volume with its two labels; an existing one is left as it is.

    The asset label is the same for every version of the volume, so a later pull finds the older ones by it.
    """
    completed = run(
        [
            "volume", "create",
            "--label", f"{LABEL_KEEP}=true",
            "--label", f"{LABEL_ASSET}={SITE_ASSET_LABEL}",
            volume,
        ],
        VOLUME_TIMEOUT_SECONDS,
    )
    if completed.returncode != 0:
        stderr = str(completed.stderr or "").strip().splitlines()
        detail = f": {stderr[0][:200]}" if stderr else ""
        raise UiAssetError(f"the site volume {volume} cannot be created{detail}")


def populate_volume(
    run: DockerRunner,
    runtime: ci_check.DockerRuntime,
    image_id: str,
    staging: Path,
    volume: str,
) -> None:
    """Run the fixed populate script once; a failure is a :class:`UiAssetError` with the first stderr line."""
    completed = run(populate_argv(runtime, image_id, staging, volume), HELPER_TIMEOUT_SECONDS)
    if completed.returncode != 0:
        stderr = str(completed.stderr or "").strip().splitlines()
        detail = f": {stderr[0][:200]}" if stderr else ""
        raise UiAssetError(f"the site volume {volume} cannot be populated{detail}")


def holder_argv(runtime: ci_check.DockerRuntime, image_id: str, volume: str, name: str) -> list[str]:
    """The never-started holder container that keeps the site volume from a prune.

    It mounts the volume read-only and carries ``agimaestro.keep=true``, so the reaper and the retention pass never
    touch it (ADR 0017 §1, "Nothing touches a holder container").
    """
    return [
        "create", "--name", name,
        "--label", f"{LABEL_KEEP}=true",
        "--label", f"{LABEL_ASSET}={volume}",
        "--network", "none",
        "--mount", f"type=volume,src={volume},dst={SITE_MOUNT},readonly",
        image_id,
        "keep",
    ]


def holder_image(run: DockerRunner, name: str) -> str | None:
    """The image the holder was created from, or ``None`` when there is no such container.

    A failed inspect that is not "no such container" is a :class:`UiAssetError`: a daemon outage must never read as a
    missing holder, which would create a second container of the same name.
    """
    completed = run(
        ["container", "inspect", "--format", "{{.Config.Image}}", name], VOLUME_TIMEOUT_SECONDS
    )
    if completed.returncode == 0:
        return str(completed.stdout or "").strip()
    output = f"{completed.stderr}\n{completed.stdout}".lower()
    if "no such container" in output or "no such object" in output:
        return None
    raise UiAssetError(f"the holder container {name} cannot be inspected")


def holder_mounts(run: DockerRunner, name: str) -> list[dict[str, Any]]:
    """The holder's mounts, read with ``container inspect --format {{json .Mounts}}``.

    A failed inspect and a value that is not a JSON array are a :class:`UiAssetError`: the holder's mount is what
    keeps the site volume from a prune, so it is never guessed.
    """
    completed = run(
        ["container", "inspect", "--format", "{{json .Mounts}}", name], VOLUME_TIMEOUT_SECONDS
    )
    if completed.returncode != 0:
        raise UiAssetError(f"the holder container {name} cannot be inspected")
    try:
        data = json.loads(str(completed.stdout or "").strip() or "[]")
    except ValueError as exc:
        raise UiAssetError(f"the holder container {name}'s mounts cannot be read: {exc}") from exc
    if data is None:
        # A container without a mount may answer `null`: no mount, so the holder is re-created with the volume.
        return []
    if not isinstance(data, list):
        raise UiAssetError(f"the holder container {name}'s mounts are not a list")
    return [dict(mount) for mount in data if isinstance(mount, Mapping)]


def mounts_site_volume(mounts: Sequence[Mapping[str, Any]], volume: str) -> bool:
    """Whether one mount list holds the site volume at :data:`SITE_MOUNT`, read-only."""
    for mount in mounts:
        if str(mount.get("Type") or "") != "volume":
            continue
        if str(mount.get("Name") or "") != volume:
            continue
        if str(mount.get("Destination") or "") != SITE_MOUNT:
            continue
        if mount.get("RW") is not False:
            continue
        return True
    return False


def ensure_holder(
    run: DockerRunner, runtime: ci_check.DockerRuntime, image_id: str, volume: str, name: str
) -> str:
    """Create the holder when it is missing or does not mount the site volume; ``created``, ``ok`` or ``replaced``.

    The holder must be created from the pinned image *and* mount the site volume read-only: a holder of that name
    without the volume, or from another image, is removed with ``docker rm`` (never ``-f``) and created again, exactly
    as a tool image's holder is refreshed when its pin changes. A holder that cannot be inspected is a
    :class:`UiAssetError`, never a second container of the same name.
    """
    image = holder_image(run, name)
    if image is None:
        state = "missing"
    elif image != image_id or not mounts_site_volume(holder_mounts(run, name), volume):
        state = "stale"
    else:
        return "ok"
    if state == "stale":
        removed = run(["rm", name], VOLUME_TIMEOUT_SECONDS)
        if removed.returncode != 0:
            stderr = str(removed.stderr or "").strip().splitlines()
            detail = f": {stderr[0][:200]}" if stderr else ""
            raise UiAssetError(f"the holder container {name} cannot be removed{detail}")
    created = run(holder_argv(runtime, image_id, volume, name), VOLUME_TIMEOUT_SECONDS)
    if created.returncode != 0:
        stderr = str(created.stderr or "").strip().splitlines()
        detail = f": {stderr[0][:200]}" if stderr else ""
        raise UiAssetError(f"the holder container {name} cannot be created{detail}")
    return "replaced" if state == "stale" else "created"


def older_site_volumes(run: DockerRunner, volume: str) -> list[str]:
    """The program's other site volumes of this asset, read with ``docker volume ls`` (never removed here).

    Every version of the volume carries ``agimaestro.asset=playwright-py``, so a pin change leaves the older one
    behind; only the volumes of that label whose name is not the current one are candidates.
    """
    completed = run(
        [
            "volume", "ls",
            "--filter", f"label={LABEL_ASSET}={SITE_ASSET_LABEL}",
            "--format", "{{.Name}}",
        ],
        VOLUME_TIMEOUT_SECONDS,
    )
    if completed.returncode != 0:
        raise UiAssetError("the browser's older site volumes cannot be listed")
    names = [line.strip() for line in str(completed.stdout or "").splitlines() if line.strip()]
    return sorted(name for name in names if name != volume and name.startswith(SITE_VOLUME_PREFIX))


def prune_older_site_volumes(run: DockerRunner, volume: str) -> dict[str, Any]:
    """Remove the program's older site volumes and report what happened: ``removed``, ``kept`` and ``error``.

    ``docker volume rm`` refuses a volume a container still uses, and that one is reported as kept, never forced: the
    holder mounts the new volume by the time this runs, so the older ones are free. A listing that fails is the
    ``error``, never an exception: the new volume is ready either way.
    """
    result: dict[str, Any] = {"removed": [], "kept": [], "error": ""}
    try:
        candidates = older_site_volumes(run, volume)
    except UiAssetError as exc:
        result["error"] = exc.reason
        return result
    for name in candidates:
        completed = run(["volume", "rm", name], VOLUME_TIMEOUT_SECONDS)
        if completed.returncode == 0:
            result["removed"].append(name)
        else:
            result["kept"].append(name)
    return result


def runner_dir(home: Path, context_id: str) -> Path:
    """``<home>/runtime-contexts/<context_id>/agimaestro``: the per-run directory mounted at ``/agimaestro``.

    It lives under the context's own directory, so the sandbox's teardown removes it with the snapshot, and it holds
    only the runner and the re-verified ``axe.min.js``.
    """
    return paths.runtime_contexts_dir(Path(home)) / str(context_id) / "agimaestro"


def prepare_runner_dir(home: Path, context_id: str, axe_source: Path) -> Path:
    """Write the runner and a copy of the verified ``axe.min.js`` into the per-run directory.

    The copy is made from the file whose SHA-256 was just checked, so the browser reads exactly the bytes the pin
    covers. Nothing else is ever written there.
    """
    target = runner_dir(Path(home), context_id)
    target.mkdir(parents=True, exist_ok=True)
    (target / RUNNER_NAME).write_bytes(runner_source())
    (target / AXE_NAME).write_bytes(Path(axe_source).read_bytes())
    return target


def runner_source() -> bytes:
    """The runner script's own bytes, read as package data (never through ``__file__``: only ``paths`` locates)."""
    from importlib import resources

    return resources.files("agi_maestro.runtime_context").joinpath(RUNNER_NAME).read_bytes()


__all__ = [
    "AXE_NAME",
    "HASH_SCRIPT",
    "HELPER_TIMEOUT_SECONDS",
    "LABEL_ASSET",
    "LABEL_KEEP",
    "MANIFEST_NAME",
    "PLAYWRIGHT_TOOL",
    "POPULATE_SCRIPT",
    "RUNNER_DIR",
    "RUNNER_NAME",
    "SERVER_ARCH_PLATFORMS",
    "SITE_ASSET_LABEL",
    "SITE_MOUNT",
    "SITE_VOLUME_PREFIX",
    "UiAssetError",
    "axe_asset",
    "create_volume",
    "docker_platform",
    "ensure_holder",
    "extract_wheels",
    "holder_argv",
    "holder_image",
    "holder_mounts",
    "load_manifest",
    "manifest_difference",
    "manifest_path",
    "mounts_site_volume",
    "older_site_volumes",
    "parse_hashes",
    "platform_for_arch",
    "playwright_spec",
    "populate_argv",
    "populate_volume",
    "prepare_runner_dir",
    "prune_older_site_volumes",
    "runner_dir",
    "runner_source",
    "save_manifest",
    "site_volume_name",
    "verify_argv",
    "verify_volume",
    "volume_exists",
    "wheel_assets",
]
