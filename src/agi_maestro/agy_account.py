"""Which plan the agy account has, asked through agy's own protocol server (ADR 0026 §3).

``agy usage`` says how much of each limit is left and never which plan the limits belong to, so the first screen of
`setup` showed a plan for every other CLI and a dash for agy. ``agy acp`` — the Agent Client Protocol server agy ships
for editors — names the plan when a session opens: ``_meta.antigravity.tier`` with a name ("Google AI Pro") and an id
("g1-pro-tier"). The server announces that field in its answer to ``initialize``, so an agy that does not know it is
never asked for a session.

- **No model call.** Two requests are sent, ``initialize`` and ``session/new``; no prompt ever is.
- **Nothing is left behind.** A session is a saved conversation, so agy gets a throw-away ``--gemini-dir``: the empty
  conversation goes away with it, and the MCP servers of the user's own agy are not started for a question about a
  name. The sign-in lives in the operating system's credential store and is found all the same; where it is a file in
  the user's agy folder instead, the server answers that nobody is signed in and the plan stays unknown.
- **Only the plan is read.** Nothing else of the answer leaves this module, and no credential file is ever opened.
- **It never raises and never waits long.** Any failure is an unknown plan (``None``), and the whole question has one
  deadline, after which the server is stopped with everything it started.
"""

from __future__ import annotations

import json
import queue
import subprocess
import tempfile
import threading
import time
from pathlib import Path
from typing import Any, Callable, Mapping

from agi_maestro import osplatform

# The whole question: two answers that take about three seconds together on a warm machine.
PLAN_TIMEOUT_SECONDS = 20.0
# How long the server may take to leave after its input closed before it is stopped.
EXIT_TIMEOUT_SECONDS = 5.0
PROTOCOL_VERSION = 1
# A plan is a product name. Anything longer is not one, and it would break every table it is printed in.
MAX_PLAN_LENGTH = 60
# The id of the plan nobody pays for. Its name has changed before, and a free plan is never recommended as the advisor
# (``first_start.recommended``), so the word has to be in what is shown.
FREE_TIER_ID = "free-tier"


def start_server(command: list[str], *, cwd: Path, env: Mapping[str, str] | None) -> Any:
    """Start the protocol server: pipes for its messages, no window, its own process tree."""
    return subprocess.Popen(
        command,
        cwd=str(cwd),
        env=dict(env) if env is not None else None,
        stdin=subprocess.PIPE,
        stdout=subprocess.PIPE,
        stderr=subprocess.DEVNULL,
        **osplatform.no_window_kwargs(),
        **osplatform.own_session_kwargs(),
    )


def read_plan(
    executable: Path | str,
    *,
    env: Mapping[str, str] | None = None,
    start: Callable[..., Any] | None = None,
    timeout: float = PLAN_TIMEOUT_SECONDS,
) -> str | None:
    """The plan of the signed-in agy account as agy names it, or ``None`` when agy does not say."""
    try:
        with tempfile.TemporaryDirectory(prefix="agm-agy-plan-", ignore_cleanup_errors=True) as scratch:
            data, work = Path(scratch) / "agy", Path(scratch) / "work"
            data.mkdir()
            work.mkdir()
            command = [str(executable), "acp", "--gemini-dir", str(data)]
            proc = (start or start_server)(command, cwd=work, env=env)
            try:
                return _ask(proc, work, time.monotonic() + max(0.0, float(timeout)))
            finally:
                _close(proc)
    except Exception:  # noqa: BLE001 - a plan nobody could read is unknown, never a failed discovery
        return None


def _ask(proc: Any, work: Path, deadline: float) -> str | None:
    """Open one empty session and read the plan out of its answer."""
    answers: queue.Queue[Mapping[str, Any] | None] = queue.Queue()
    threading.Thread(target=_read_answers, args=(proc.stdout, answers), name="agm-agy-plan", daemon=True).start()
    hello = _call(proc, answers, 1, "initialize",
                  {"protocolVersion": PROTOCOL_VERSION, "clientCapabilities": {}}, deadline)
    capabilities = hello.get("agentCapabilities") if hello is not None else None
    if not _antigravity(capabilities).get("tier"):
        return None
    session = _call(proc, answers, 2, "session/new", {"cwd": str(work), "mcpServers": []}, deadline)
    return plan_name(_antigravity(session).get("tier"))


def plan_name(tier: Any) -> str | None:
    """The plan of one ``tier`` document as it is shown, or ``None`` when it names none."""
    if not isinstance(tier, Mapping):
        return None
    raw = tier.get("name")
    name = " ".join(raw.split()) if isinstance(raw, str) else ""
    if str(tier.get("id") or "").strip().lower() == FREE_TIER_ID and "free" not in name.lower():
        name = f"Free ({name})" if name else "Free"
    return name if name and len(name) <= MAX_PLAN_LENGTH and name.isprintable() else None


def _antigravity(document: Any) -> Mapping[str, Any]:
    """agy's own part of a protocol answer: ``_meta.antigravity``, or an empty mapping."""
    meta = document.get("_meta") if isinstance(document, Mapping) else None
    own = meta.get("antigravity") if isinstance(meta, Mapping) else None
    return own if isinstance(own, Mapping) else {}


def _read_answers(stream: Any, answers: "queue.Queue[Mapping[str, Any] | None]") -> None:
    """Hand over every JSON object the server prints, one per line; ``None`` says that it stopped talking."""
    try:
        for raw in stream:
            try:
                message = json.loads(raw)
            except ValueError:
                continue
            if isinstance(message, dict):
                answers.put(message)
    except (OSError, ValueError):
        pass  # the pipe was closed under the reader: the server is gone
    finally:
        answers.put(None)


def _call(
    proc: Any,
    answers: "queue.Queue[Mapping[str, Any] | None]",
    number: int,
    method: str,
    params: Mapping[str, Any],
    deadline: float,
) -> Mapping[str, Any] | None:
    """Send one request and wait for its result; an error, silence or a closed pipe is ``None``."""
    request = {"jsonrpc": "2.0", "id": number, "method": method, "params": dict(params)}
    proc.stdin.write(json.dumps(request).encode("utf-8") + b"\n")
    proc.stdin.flush()
    while True:
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            return None
        try:
            message = answers.get(timeout=remaining)
        except queue.Empty:
            return None
        if message is None:
            return None
        # The server also sends notifications and requests of its own; only the answer to this request ends the wait.
        if message.get("id") == number and "method" not in message:
            result = message.get("result")
            return result if isinstance(result, Mapping) else None


def _close(proc: Any) -> None:
    """End the server: closing its input asks it to leave, and one that stays is stopped with its children."""
    try:
        proc.stdin.close()
    except (OSError, ValueError):
        pass
    try:
        proc.wait(timeout=EXIT_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        osplatform.kill_tree(proc)
        try:
            proc.wait(timeout=EXIT_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            pass
