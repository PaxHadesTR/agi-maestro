"""Runtime signal sources: validation, scrubbing and bounded in-memory fetching (ADR 0016 §3).

Wave 1 supports three read-only log sources:

- ``command:<argv>``: stored as an argv list, run without a shell, with a cleaned environment, a 60 s hard timeout
  and a 50 MB / 50,000-line cap. Shells, wrapper programs that run another program, inline-code interpreters and
  credential-bearing arguments are refused unconditionally.
- ``file:<path>``: a regular file only (symlinks, FIFOs, devices and directories are refused via ``lstat``), read up
  to the same byte and line caps.
- ``docker:<name>``: ``docker logs --since <window> --tail <lines> <name>`` through ``ci_check.docker_runtime()``
  (so ``wsl.exe -e docker`` works on Windows); the container name is strictly validated.

Raw log lines stay in memory only and are never written to disk, temp files, logs or exception messages.
"""

from __future__ import annotations

import json
import os
import re
import shlex
import stat
import subprocess
import threading
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

from agi_maestro import ci_check, osplatform, redaction

SOURCE_KINDS: tuple[str, ...] = ("command", "file", "docker")

DEFAULT_WINDOW = "24h"
DEFAULT_MAX_LINES = 50_000
DEFAULT_MAX_BYTES = 50 * 1024 * 1024  # 50 MB
DEFAULT_TIMEOUT_SECONDS = 60

_CHUNK_BYTES = 65_536

# Normalized shell executable names refused unconditionally as the program of a command source.
FORBIDDEN_SHELLS: frozenset[str] = frozenset({
    "sh",
    "bash",
    "zsh",
    "dash",
    "ksh",
    "fish",
    "cmd",
    "powershell",
    "pwsh",
    "wsl",
})

# Wrapper programs refused unconditionally as the program of a command source: each one runs another program named in
# its own arguments (``env bash -c ...``, ``xargs sh -c ...``, ``timeout 5 bash -c ...``), which would bypass the shell
# and interpreter rules. ``wsl`` is also a shell name and is refused there first.
FORBIDDEN_WRAPPERS: frozenset[str] = frozenset({
    "env",
    "xargs",
    "nohup",
    "timeout",
    "nice",
    "ionice",
    "stdbuf",
    "setsid",
    "sudo",
    "doas",
    "su",
    "runuser",
    "chroot",
    "busybox",
    "toybox",
    "start",
    "wsl",
    "script",
    "watch",
    "flock",
    "strace",
    "ltrace",
    "gdb",
})

# Scripting interpreters refused when given an inline-code flag. A versioned name is normalized first
# (``python3.12`` -> ``python3`` -> ``python``, ``nodejs`` -> ``node``).
SCRIPTING_INTERPRETERS: frozenset[str] = frozenset({
    "python",
    "python3",
    "pythonw",
    "py",
    "pyw",
    "node",
    "nodejs",
    "tsx",
    "ts-node",
    "perl",
    "ruby",
    "php",
    "deno",
    "bun",
})

# Interpreter aliases: the name that carries the inline-code flags of another interpreter.
_INTERPRETER_ALIASES: dict[str, str] = {
    "python3": "python",
    "pythonw": "python",
    "pyw": "py",
    "nodejs": "node",
}

# Flags that make a shell run the command in its next argument (``bash -c``, ``cmd /c``, ``powershell -Command``).
_SHELL_INLINE_FLAGS: frozenset[str] = frozenset({"-c", "/c", "-command"})

# Inline-code short flags (for any scripting interpreter) and extra flags for interpreters where -p evaluates code.
_INLINE_SHORT_FLAGS: frozenset[str] = frozenset({"c", "e", "E", "r"})
_EVAL_PRINT_INTERPRETERS: frozenset[str] = frozenset({"node", "perl", "ruby", "ts-node", "bun", "deno"})
_INLINE_LONG_FLAGS: frozenset[str] = frozenset({"--eval", "--command", "--print"})

# Valid Docker container name (ADR 0016 §3).
DOCKER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")

# Credential-bearing argument patterns beyond what redaction.redact_text already catches.
_CREDENTIAL_FLAG_RE = re.compile(
    r"(?i)^--?(?:password|passwd|pwd|token|secret|api[-_]?key|auth[-_]?token|access[-_]?token|bearer|credential)(?:=.*)?$"
)
_CREDENTIAL_KV_RE = re.compile(
    r"(?i)(?:^|[?&;,])(?:password|passwd|pwd|token|secret|api[-_]?key|apikey|access[-_]?token|auth[-_]?token|client[-_]?secret|credential)="
)
_HEADER_FLAG_RE = re.compile(r"^(?:-H|--header)(?:=.*)?$")
_URL_USERINFO_RE = re.compile(r"(?i)\b[a-z][a-z0-9+.\-]*://[^/\s@]+@")
_AT_CRED_FILE_RE = re.compile(
    r"(?i)(?:^|[^A-Za-z0-9_])@([^\s\"']+)$"
)
_CRED_FILENAME_TOKENS: tuple[str, ...] = (
    "cred",
    "secret",
    "token",
    "passwd",
    "password",
    "netrc",
    "auth",
    "cookie",
    "header",
    "htpasswd",
    "npmrc",
    "pypirc",
    "dockercfg",
    "kubeconfig",
    ".env",
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    "id_rsa",
    "id_ed25519",
    "id_ecdsa",
)

# Cleaned environment allowlist (ADR 0016 §3). ``COMSPEC`` is not kept: the command runs without a shell.
_ALLOWED_ENV_EXACT: frozenset[str] = frozenset({
    "PATH",
    "PATHEXT",
    "HOME",
    "USERPROFILE",
    "SYSTEMROOT",
    "TEMP",
    "TMP",
    "LANG",
})
_ALLOWED_ENV_PREFIXES: tuple[str, ...] = ("LC_", "DOCKER_")

# Test seam: callable(argv, env, timeout, max_bytes, max_lines) -> list[str]
CommandRunner = Callable[[list[str], dict[str, str], int, int, int], list[str]]


class RuntimeSourceError(ValueError):
    """A runtime signal source is invalid, unsafe, or could not be fetched."""


@dataclass(frozen=True)
class ParsedSource:
    """Validated, scrubbed representation of a runtime signal source."""

    kind: str
    spec: dict[str, Any]
    display_spec: str

    def spec_json(self) -> str:
        return json.dumps(self.spec, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def normalize_program_name(program: str) -> str:
    """Normalize an executable path/name: basename, lowercase, strip Windows suffixes and version suffixes."""
    raw = str(program or "").strip()
    if not raw:
        return ""
    base = re.split(r"[\\/]", raw)[-1].lower()
    for suffix in (".exe", ".cmd", ".bat", ".com"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
            break
    # Strip trailing version suffixes like bash5, bash-5.2, pwsh7, python3.12, node20.
    stripped = re.sub(r"[-._]?\d+(?:\.\d+)*$", "", base)
    return stripped or base


def _normalize_interpreter_name(program: str) -> str:
    """Normalize an interpreter name: ``python3.12`` -> ``python3`` -> ``python``, ``nodejs`` -> ``node``.

    The dotted version goes first (``python3.12`` -> ``python3``), then the trailing major version
    (``python3`` -> ``python``), then the remaining aliases (``pythonw``, ``pyw``, ``nodejs``). The result is the name
    whose inline-code flags apply.
    """
    raw = str(program or "").strip()
    if not raw:
        return ""
    base = re.split(r"[\\/]", raw)[-1].lower()
    for suffix in (".exe", ".cmd", ".bat", ".com"):
        if base.endswith(suffix):
            base = base[: -len(suffix)]
            break
    base = re.sub(r"\.\d+$", "", base) or base
    base = re.sub(r"[-._]?\d+$", "", base) or base
    return _INTERPRETER_ALIASES.get(base, base)


def _looks_like_credential_file(path_text: str) -> bool:
    lowered = path_text.replace("\\", "/").lower()
    if any(tok in lowered for tok in _CRED_FILENAME_TOKENS):
        return True
    if "/.docker/config.json" in lowered or "/.aws/" in lowered or "/.ssh/" in lowered:
        return True
    return False


def _argument_has_credential(arg: str) -> str | None:
    """Return a reason if ``arg`` carries a credential or header, else ``None``."""
    text = str(arg)
    if _HEADER_FLAG_RE.match(text) or (text.startswith("-H") and len(text) > 2):
        return "header arguments (-H/--header) are not allowed in runtime command sources"
    if _CREDENTIAL_FLAG_RE.match(text):
        return "credential-bearing flags are not allowed in runtime command sources"
    if _CREDENTIAL_KV_RE.search(text):
        return "credential-bearing key=value arguments are not allowed in runtime command sources"
    if _URL_USERINFO_RE.search(text):
        return "URLs with embedded credentials/userinfo are not allowed in runtime command sources"
    if redaction.redact_text(text) != text:
        return "credential-like values are not allowed in runtime command sources"
    at_match = _AT_CRED_FILE_RE.search(text)
    if at_match and _looks_like_credential_file(at_match.group(1)):
        return "@file references to credential-like files are not allowed in runtime command sources"
    return None


def credential_reason(text: str) -> str | None:
    """Return a reason if ``text`` carries a credential or a header, else ``None``.

    The public form of :func:`_argument_has_credential`: the runtime context (ADR 0017 §1) applies the same rules to
    an environment value, an argv token and a compose service's ``command``, ``entrypoint`` and ``healthcheck``, so
    the rule lives in one place. The existing callers keep their behaviour unchanged.
    """
    return _argument_has_credential(text)


def _has_inline_code_flag(interpreter: str, args: Sequence[str]) -> bool:
    """Whether ``args`` passes an inline-code execution flag to ``interpreter``."""
    short_flags = set(_INLINE_SHORT_FLAGS)
    if interpreter in _EVAL_PRINT_INTERPRETERS:
        short_flags.add("p")
    for idx, raw in enumerate(args):
        arg = str(raw)
        if arg == "--":
            break
        if interpreter == "deno" and idx == 0 and arg == "eval":
            return True
        if arg in _INLINE_LONG_FLAGS or any(arg.startswith(flag + "=") for flag in _INLINE_LONG_FLAGS):
            return True
        if arg.startswith("-") and not arg.startswith("--") and len(arg) >= 2:
            # Check either exact -c/-e/-E/-r/-p or bundled/attached forms like -pe, -e'...', -c'...'.
            flag_chars = arg[1:]
            if flag_chars[0] in short_flags:
                return True
            if all(ch.isalpha() for ch in flag_chars) and any(ch in short_flags for ch in flag_chars):
                return True
    return False


def validate_command_argv(argv: Sequence[str]) -> list[str]:
    """Validate and scrub a ``command:`` argv list. Raises :class:`RuntimeSourceError` if unsafe."""
    if not isinstance(argv, (list, tuple)) or not argv:
        raise RuntimeSourceError("A command source must provide a non-empty argv list.")
    parts = [str(item) for item in argv]
    program = parts[0].strip()
    if not program:
        raise RuntimeSourceError("A command source must name an executable as its first argument.")

    norm = normalize_program_name(program)
    if norm in FORBIDDEN_SHELLS:
        raise RuntimeSourceError(
            f"Refused shell executable {program!r} as a runtime command source (shells are forbidden)."
        )
    if norm in FORBIDDEN_WRAPPERS:
        raise RuntimeSourceError(
            f"Refused wrapper program {program!r} as a runtime command source "
            "(a wrapper runs another program, which would bypass the shell rule)."
        )

    interpreter = _normalize_interpreter_name(program)
    if interpreter in SCRIPTING_INTERPRETERS and _has_inline_code_flag(interpreter, parts[1:]):
        raise RuntimeSourceError(
            f"Refused scripting interpreter {program!r} with an inline-code flag."
        )

    for index, arg in enumerate(parts[1:], start=1):
        reason = _argument_has_credential(arg)
        if reason is not None:
            raise RuntimeSourceError(f"Refused runtime command source: {reason}.")
        # A shell anywhere in the argv is refused whatever follows it: a program that passes it on runs it, and its
        # flags come in too many shapes (`-lc`, `--login -c`, `-NoProfile -Command`, `/q /c`) to tell apart safely.
        if normalize_program_name(arg) in FORBIDDEN_SHELLS:
            raise RuntimeSourceError(
                f"Refused runtime command source: argument {arg!r} names a shell, which a command source never runs."
            )

    # Scrubbed form: redaction must not change anything (we already refused credentials above).
    scrubbed = [redaction.redact_text(item) for item in parts]
    if scrubbed != parts:
        raise RuntimeSourceError("Refused runtime command source: argument contains a credential.")
    return scrubbed


def validate_docker_name(name: str) -> str:
    """Validate a Docker container name against ``[A-Za-z0-9][A-Za-z0-9_.-]*``."""
    text = str(name or "").strip()
    if not text or not DOCKER_NAME_RE.fullmatch(text):
        raise RuntimeSourceError(
            f"Invalid Docker container name {name!r}; must match [A-Za-z0-9][A-Za-z0-9_.-]*."
        )
    return text


def validate_regular_file(path: Path | str) -> Path:
    """Check with ``lstat`` that ``path`` is an existing regular file (no symlinks, FIFOs, devices or dirs)."""
    target = Path(str(path))
    if not str(path).strip():
        raise RuntimeSourceError("A file source must provide a non-empty path.")
    try:
        st = os.lstat(target)
    except OSError as exc:
        raise RuntimeSourceError(f"Runtime log file cannot be accessed: {exc.strerror or type(exc).__name__}.") from exc
    if stat.S_ISLNK(st.st_mode):
        raise RuntimeSourceError("Symlinks are refused as runtime log file sources.")
    if not stat.S_ISREG(st.st_mode):
        raise RuntimeSourceError("Only regular files are allowed as runtime log file sources.")
    return target


def _is_windows() -> bool:
    """Whether the host is Windows (a seam: tests patch it to exercise both command parsers)."""
    return osplatform.IS_WINDOWS


def _strip_one_quote_pair(token: str) -> str:
    """Strip one pair of surrounding quotes from a token, as ``shlex`` with ``posix=False`` leaves them."""
    if len(token) >= 2 and token[0] == token[-1] and token[0] in ("'", '"'):
        return token[1:-1]
    return token


def _split_command(text: str) -> list[str]:
    """Split a ``command:`` spec into argv, keeping Windows paths intact on Windows.

    ``shlex.split(posix=True)`` treats a backslash as an escape, so ``C:\\logs\\app.log`` would lose its separators.
    On Windows the split keeps them and one pair of surrounding quotes is stripped per token; elsewhere the POSIX rules
    apply. A quoted argument with spaces works the same way on both.
    """
    try:
        if _is_windows():
            return [_strip_one_quote_pair(token) for token in shlex.split(text, posix=False)]
        return shlex.split(text, posix=True)
    except ValueError as exc:
        raise RuntimeSourceError(f"Could not parse command argv: {exc}") from exc


def parse_source_spec(raw_spec: str) -> ParsedSource:
    """Parse ``docker:<name>``, ``file:<path>`` or ``command:<argv>`` into a validated :class:`ParsedSource`."""
    text = str(raw_spec or "").strip()
    if ":" not in text:
        raise RuntimeSourceError(
            "Runtime source must start with 'docker:', 'file:' or 'command:'."
        )
    kind, _, rest = text.partition(":")
    kind = kind.strip().lower()
    rest = rest.strip()
    if kind == "docker":
        name = validate_docker_name(rest)
        return ParsedSource(kind="docker", spec={"container": name}, display_spec=f"docker:{name}")
    if kind == "file":
        if not rest:
            raise RuntimeSourceError("A file source must provide a path after 'file:'.")
        if redaction.redact_text(rest) != rest:
            raise RuntimeSourceError("Refused file source: path appears to contain a credential.")
        return ParsedSource(kind="file", spec={"path": rest}, display_spec=f"file:{rest}")
    if kind == "command":
        if not rest:
            raise RuntimeSourceError("A command source must provide a command after 'command:'.")
        argv = _split_command(rest)
        cleaned = validate_command_argv(argv)
        display = "command:" + " ".join(shlex.quote(p) for p in cleaned)
        return ParsedSource(kind="command", spec={"argv": cleaned}, display_spec=display)
    raise RuntimeSourceError(
        f"Unknown runtime source kind {kind!r}; expected 'docker:', 'file:' or 'command:'."
    )


def clean_command_env(base_env: Mapping[str, str] | None = None) -> dict[str, str]:
    """Return the cleaned environment for runtime log commands (ADR 0016 §3).

    Keeps only ``PATH``, ``PATHEXT``, ``HOME``/``USERPROFILE``, ``SYSTEMROOT``, ``TEMP``/``TMP``, locale vars
    (``LANG``, ``LC_*``) and ``DOCKER_*``. ``COMSPEC`` is not kept: the command runs without a shell.
    """
    source = os.environ if base_env is None else base_env
    cleaned: dict[str, str] = {}
    for key, value in source.items():
        name = str(key)
        upper = name.upper()
        if upper in _ALLOWED_ENV_EXACT or any(upper.startswith(prefix) for prefix in _ALLOWED_ENV_PREFIXES):
            cleaned[name] = str(value)
    return cleaned


def _stream_lines_from_bytes(
    read_chunk: Callable[[int], bytes],
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_lines: int = DEFAULT_MAX_LINES,
) -> list[str]:
    """Read raw bytes in memory up to ``max_bytes`` and ``max_lines`` without touching disk."""
    lines: list[str] = []
    total_bytes = 0
    buf = bytearray()
    while total_bytes < max_bytes and len(lines) < max_lines:
        to_read = min(_CHUNK_BYTES, max_bytes - total_bytes)
        chunk = read_chunk(to_read)
        if not chunk:
            break
        total_bytes += len(chunk)
        buf.extend(chunk)
        while len(lines) < max_lines:
            nl = buf.find(b"\n")
            if nl == -1:
                break
            raw_line = bytes(buf[:nl])
            del buf[: nl + 1]
            if raw_line.endswith(b"\r"):
                raw_line = raw_line[:-1]
            lines.append(raw_line.decode("utf-8", errors="replace"))
    if buf and len(lines) < max_lines:
        raw_line = bytes(buf)
        if raw_line.endswith(b"\r"):
            raw_line = raw_line[:-1]
        lines.append(raw_line.decode("utf-8", errors="replace"))
    return lines


def _default_command_runner(
    argv: list[str],
    env: dict[str, str],
    timeout: int,
    max_bytes: int,
    max_lines: int,
) -> list[str]:
    """Run ``argv`` without a shell, streaming output up to ``max_bytes``/``max_lines`` with a hard timeout."""
    kwargs: dict[str, Any] = {
        "stdout": subprocess.PIPE,
        "stderr": subprocess.STDOUT,
        "stdin": subprocess.DEVNULL,
        "shell": False,
        "env": env,
        **osplatform.no_window_kwargs(),
        **osplatform.own_session_kwargs(),
    }
    try:
        proc = subprocess.Popen(argv, **kwargs)
    except OSError as exc:
        raise RuntimeSourceError(f"Runtime command failed to start: {exc.strerror or type(exc).__name__}.") from exc

    timed_out = threading.Event()

    def _on_timeout() -> None:
        timed_out.set()
        osplatform.kill_tree(proc)

    timer = threading.Timer(float(timeout), _on_timeout)
    timer.daemon = True
    timer.start()
    lines: list[str] = []
    try:
        assert proc.stdout is not None
        lines = _stream_lines_from_bytes(proc.stdout.read, max_bytes=max_bytes, max_lines=max_lines)
    finally:
        # Close the pipe and reap the child whatever happened above: a read that raises must not leave the process
        # running or its stdout open.
        timer.cancel()
        if proc.stdout is not None:
            try:
                proc.stdout.close()
            except OSError:
                pass
        if proc.poll() is None:
            # Output cap reached while child still running, or reading raised: stop it cleanly.
            osplatform.kill_tree(proc)
        try:
            proc.wait(timeout=5)
        except subprocess.TimeoutExpired:
            osplatform.kill_tree(proc)
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                pass

    if timed_out.is_set():
        raise RuntimeSourceError(f"Runtime command timed out after {timeout} s.")
    if proc.returncode not in (0, None) and not lines:
        raise RuntimeSourceError(f"Runtime command exited with status {proc.returncode}.")
    return lines


# Seam for tests to replace subprocess execution without starting real processes.
COMMAND_RUNNER: CommandRunner = _default_command_runner


def fetch_command_source(
    argv: Sequence[str],
    *,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_lines: int = DEFAULT_MAX_LINES,
    base_env: Mapping[str, str] | None = None,
    runner: CommandRunner | None = None,
) -> list[str]:
    """Validate and run a ``command:`` source, returning bounded raw lines in memory."""
    cleaned_argv = validate_command_argv(argv)
    cleaned_env = clean_command_env(base_env)
    fn = COMMAND_RUNNER if runner is None else runner
    return fn(cleaned_argv, cleaned_env, int(timeout), int(max_bytes), int(max_lines))


def fetch_file_source(
    path: Path | str,
    *,
    max_bytes: int = DEFAULT_MAX_BYTES,
    max_lines: int = DEFAULT_MAX_LINES,
) -> list[str]:
    """Validate (via ``lstat``) and read a regular log file into memory up to the caps."""
    target = validate_regular_file(path)
    st = os.lstat(target)
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_BINARY", 0)
    try:
        fd = os.open(str(target), flags)
    except OSError as exc:
        raise RuntimeSourceError(f"Could not open runtime log file: {exc.strerror or type(exc).__name__}.") from exc
    try:
        fst = os.fstat(fd)
        if not stat.S_ISREG(fst.st_mode) or (st.st_ino and fst.st_ino != st.st_ino):
            raise RuntimeSourceError("Only regular files are allowed as runtime log file sources.")
        with os.fdopen(fd, "rb") as fh:
            fd = -1
            return _stream_lines_from_bytes(fh.read, max_bytes=int(max_bytes), max_lines=int(max_lines))
    finally:
        if fd >= 0:
            try:
                os.close(fd)
            except OSError:
                pass


def fetch_docker_source(
    container_name: str,
    *,
    window: str = DEFAULT_WINDOW,
    max_lines: int = DEFAULT_MAX_LINES,
    max_bytes: int = DEFAULT_MAX_BYTES,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    runtime: ci_check.DockerRuntime | None = None,
    base_env: Mapping[str, str] | None = None,
    runner: CommandRunner | None = None,
) -> list[str]:
    """Fetch bounded logs from a local Docker container via ``ci_check.docker_runtime()``."""
    name = validate_docker_name(container_name)
    rt = runtime if runtime is not None else ci_check.docker_runtime()
    if rt is None:
        raise RuntimeSourceError("Docker runtime is not available on this host.")
    argv = [*rt.command, "logs", "--since", str(window), "--tail", str(int(max_lines)), name]
    cleaned_env = clean_command_env(base_env)
    fn = COMMAND_RUNNER if runner is None else runner
    return fn(argv, cleaned_env, int(timeout), int(max_bytes), int(max_lines))


def fetch_source(
    kind: str,
    spec: Mapping[str, Any],
    *,
    window: str = DEFAULT_WINDOW,
    max_lines: int = DEFAULT_MAX_LINES,
    max_bytes: int = DEFAULT_MAX_BYTES,
    timeout: int = DEFAULT_TIMEOUT_SECONDS,
    runtime: ci_check.DockerRuntime | None = None,
    base_env: Mapping[str, str] | None = None,
    runner: CommandRunner | None = None,
) -> list[str]:
    """Dispatch a stored source record to the matching bounded fetcher."""
    if kind == "command":
        return fetch_command_source(
            spec.get("argv") or [],
            timeout=timeout,
            max_bytes=max_bytes,
            max_lines=max_lines,
            base_env=base_env,
            runner=runner,
        )
    if kind == "file":
        return fetch_file_source(
            str(spec.get("path") or ""),
            max_bytes=max_bytes,
            max_lines=max_lines,
        )
    if kind == "docker":
        return fetch_docker_source(
            str(spec.get("container") or ""),
            window=window,
            max_lines=max_lines,
            max_bytes=max_bytes,
            timeout=timeout,
            runtime=runtime,
            base_env=base_env,
            runner=runner,
        )
    raise RuntimeSourceError(f"Unknown runtime source kind {kind!r}.")
