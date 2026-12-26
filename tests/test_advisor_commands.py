"""`setup`, `advisor show|set` and `ask` (ADR 0013 §2-§3).

Every external effect is faked: the discovery collection, the backend registry, the advisor's runner and the
terminal. No test starts a real `claude`, `codex`, `vibe` or `agy`, and none touches a real installation.
"""

from __future__ import annotations

import builtins
import json
import subprocess
import sys
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import advisor, cli, discovery, embedding_settings, local_models, mcp_auth, paths
from agi_maestro.backends.base import (
    AdvisorSupport,
    AdvisorTurnResult,
    Discovery,
    InstructionsMode,
    McpAttach,
    ModelInfo,
    QuotaReading,
)
from agi_maestro.backends.claude import ClaudeBackend
from agi_maestro.backends.agy import AgyBackend
from agi_maestro.backends.vibe import VibeBackend
from agi_maestro.cli_exit import NeedsHuman
from agi_maestro.db import connect, initialize


@pytest.fixture(autouse=True)
def _no_local_model_probe(monkeypatch: pytest.MonkeyPatch) -> None:
    """The embedding question states what a `yes` would download; no test probes the machine or downloads it.

    The runtime probe is replaced with "not installed", and the consent plan with a plan that installs nothing, so a
    `yes` records the answer and falls back with the reason instead of reaching a real download.
    """
    monkeypatch.setattr(
        local_models,
        "detect_runtime",
        lambda **kwargs: local_models.RuntimeStatus(False, reason=local_models.RUNTIME_MISSING_REASON),
    )
    monkeypatch.setattr(
        cli,
        "_local_consent_plan",
        lambda: (
            local_models.RuntimeStatus(False, reason=local_models.RUNTIME_MISSING_REASON),
            local_models.InstallPlan(local_models.INSTALL_NONE, "linux", reason="no pinned checksum in a test"),
            None,
        ),
    )


CLAUDE_STREAM = "\n".join([
    json.dumps({"type": "system", "subtype": "init", "model": "claude-opus-4-5-20251101"}),
    json.dumps({"type": "assistant", "message": {"content": [
        {"type": "tool_use", "name": "Read", "input": {"file_path": "src/app.py"}},
    ]}}),
    json.dumps({"type": "result", "subtype": "success", "result": "Two findings.", "total_cost_usd": 0.03}),
])


# --- fakes ---------------------------------------------------------------------------------------------------------

class _RecordingRunner:
    """A stand-in for `subprocess.run`: records every argv and never starts a real CLI.

    It also reads the private MCP configuration file and the instructions file while the run is in progress, which is
    the only moment they exist, and checks the token they carry against the database.
    """

    def __init__(self, *, db_path: Path | None = None, stdout: str = "", stderr: str = "",
                 returncode: int = 0) -> None:
        self.calls: list[tuple[list[str], dict[str, Any]]] = []
        self.db_path = db_path
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode
        self.config_paths: list[Path] = []
        self.config_documents: list[dict[str, Any]] = []
        self.token_checks: list[bool] = []
        self.instructions_paths: list[Path] = []
        self.instructions_texts: list[str] = []

    def __call__(self, argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        self.calls.append((list(argv), dict(kwargs)))
        config = _flag_value(argv, "--mcp-config")
        if config is not None:
            path = Path(config)
            self.config_paths.append(path)
            document = json.loads(path.read_text(encoding="utf-8"))
            self.config_documents.append(document)
            if self.db_path is not None:
                token = document["mcpServers"]["agi-maestro"]["env"][mcp_auth.ENV_TOKEN]
                self.token_checks.append(mcp_auth.authenticate(self.db_path, token) is not None)
        instructions = _flag_value(argv, "--append-system-prompt-file")
        if instructions is not None:
            path = Path(instructions)
            self.instructions_paths.append(path)
            self.instructions_texts.append(path.read_text(encoding="utf-8"))
        return subprocess.CompletedProcess(argv, self.returncode, stdout=self.stdout, stderr=self.stderr)


def _flag_value(argv: list[str], flag: str) -> str | None:
    for index, item in enumerate(argv):
        if item == flag and index + 1 < len(argv):
            return argv[index + 1]
    return None


def _support(mcp_attach: McpAttach = McpAttach.FLAG) -> AdvisorSupport:
    def build(**kwargs: Any) -> list[str]:
        return ["cli"]

    def parse(stdout: str, stderr: str, returncode: int) -> AdvisorTurnResult:
        return AdvisorTurnResult()

    return AdvisorSupport(
        mcp_attach=mcp_attach,
        instructions=InstructionsMode.INITIAL_PROMPT,
        interactive_command=build,
        one_shot_command=build,
        parse_one_shot=parse,
    )


def _model(backend: str, slug: str) -> ModelInfo:
    return ModelInfo(ref=f"{backend}:{slug}", provider_model_id=slug, family="unknown", line=slug)


def _installed(backend: str, *, logged_in: bool | None = None) -> Discovery:
    return Discovery(backend=backend, installed=True, executable=Path(f"/opt/bin/{backend}"), version="1.0",
                     logged_in=logged_in)


def _snapshot(*, discoveries: list[Discovery] | None = None, models: list[ModelInfo] | None = None,
              quota: list[tuple[str, QuotaReading]] | None = None) -> discovery.Snapshot:
    host = discovery.HostFacts(os="windows", cpu_count=8, memory_bytes=16 * 1024 ** 3, gpus=[], data_dir="C:/data")
    return discovery.Snapshot(taken_at="2026-11-29T10:00:00.000000Z", host=host,
                              discoveries=list(discoveries or []), models=list(models or []),
                              quota=list(quota or []), eligibility=[], capabilities={})


def _db(tmp_path: Path) -> Path:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    return db


def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str], *, tty: bool = True,
         answers: tuple[str, ...] = (), typed: str = "y") -> Path:
    """A throw-away database, data directory and config file, and the command line under test."""
    db = _db(tmp_path)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    # The config file is per test: the suite's own AGI_MAESTRO_CONFIG is shared by every test in the session.
    monkeypatch.setattr(paths, "config_path", lambda env=None: tmp_path / "config" / "config.toml")
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    # `setup` starts the Engine through `runner.ensure_engine`, and this suite never starts a process.
    monkeypatch.setattr("agi_maestro.engine.runner.ensure_engine",
                        lambda home, **kwargs: {"pid": 4242, "started": True})
    # Never probe the real machine's login entry or MCP config files in these tests.
    from agi_maestro import first_start

    monkeypatch.setattr(first_start, "_autostart_state", lambda home, entry, plan: (False, None))
    monkeypatch.setattr(first_start, "_existing_mcp_home", lambda backend, home: None)
    monkeypatch.setattr(first_start, "open_browser", lambda url: True)
    monkeypatch.setattr(cli, "_launch_models_setup",
                        lambda ensure=None: {"status": "STARTED", "job_id": "JOB-MODELS", "deduplicated": False,
                                             "log_path": str(tmp_path / "logs" / "job-JOB-MODELS.log")})
    monkeypatch.setattr(sys.stdin, "isatty", lambda: tty, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: tty, raising=False)
    queue = list(answers)

    def answer(prompt: str = "") -> str:
        if queue:
            return queue.pop(0)
        if answers:
            # A wizard that asks more questions than the test answered would loop forever: fail loudly instead.
            raise AssertionError(f"the wizard asked more questions than the test answered: {prompt!r}")
        return typed

    monkeypatch.setattr(builtins, "input", answer)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


# --- setup ---------------------------------------------------------------------------------------------------------
#
# `setup` is the first start in one command: it walks seven steps. These tests are about the advisor step and the
# wizard's own gate; `tests/test_first_install_flow.py` walks the whole conversation with every step faked.

def _setup_snapshot(*, installed: tuple[str, ...] = ("claude",), logged_in: bool | None = True,
                    models: tuple[str, ...] = ("claude:opus",)) -> discovery.Snapshot:
    """A snapshot with these CLIs installed: step 1 needs one, or it stops the wizard (exit 3)."""
    return _snapshot(discoveries=[_installed(name, logged_in=logged_in) for name in installed],
                     models=[_model(ref.partition(":")[0], ref.partition(":")[2]) for ref in models])


def test_setup_refuses_without_a_terminal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["setup"], tty=False)

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 3
    assert not paths.config_path().exists()


def test_setup_refuses_under_the_advisor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["setup"], tty=True)
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 3
    assert not paths.config_path().exists()


def test_setup_yes_still_needs_a_terminal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """`--yes` takes the recommendations; it is still a human-only step and refuses without a terminal."""
    _cli(tmp_path, monkeypatch, ["setup", "--yes"], tty=False)
    monkeypatch.setattr(discovery, "collect", lambda *args, **kwargs: _setup_snapshot())

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 3
    assert not paths.config_path().exists()


def test_setup_names_the_agent_clis_and_stops_with_exit_three(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """A machine with no agent CLI learns which ones exist and where they come from, then exits 3."""
    _cli(tmp_path, monkeypatch, ["setup"], tty=True)
    monkeypatch.setattr(discovery, "collect", lambda *args, **kwargs: _snapshot())
    monkeypatch.setattr(discovery, "save_snapshot", lambda *args, **kwargs: 1)

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 3
    # The table of the CLIs and where each comes from is the screen; the reason is the command's error line.
    out = capsys.readouterr().out
    assert "https://github.com/openai/codex" in out and "https://docs.mistral.ai" in out
    assert "No agent CLI was found" in str(raised.value)
    assert not paths.config_path().exists()


def test_setup_says_so_when_no_backend_can_be_the_advisor(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """An installed CLI that is not logged in is no candidate: the step says so and nothing is written."""
    _cli(tmp_path, monkeypatch, ["setup"], tty=True, answers=("n",))
    monkeypatch.setattr(discovery, "collect",
                        lambda *args, **kwargs: _setup_snapshot(logged_in=False))
    monkeypatch.setattr(discovery, "save_snapshot", lambda *args, **kwargs: 1)
    monkeypatch.setattr("agi_maestro.backends.registry.default_backends",
                        lambda *args, **kwargs: [ClaudeBackend(executable="/opt/bin/claude")])

    cli.main()

    out = capsys.readouterr().out
    assert "No backend can be the advisor" in out
    # The login it needs is named, with the CLI's own command.
    assert "claude is not signed in: sign in with `claude, then /login`" in out
    assert not paths.config_path().exists()


def test_setup_uses_a_ready_local_model_without_asking(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """Matching runs silently: a local model that is there is used without asking (ADR 0016 §4)."""
    db = _cli(tmp_path, monkeypatch, ["setup"], tty=True, answers=("", "", "n"))
    monkeypatch.setattr(discovery, "collect", lambda *args, **kwargs: _setup_snapshot())
    monkeypatch.setattr(discovery, "save_snapshot", lambda *args, **kwargs: 1)
    monkeypatch.setattr("agi_maestro.backends.registry.default_backends",
                        lambda *args, **kwargs: [ClaudeBackend(executable="/opt/bin/claude")])

    class _Ready:
        name = "ollama"
        model = "nomic-embed-text:v1.5@sha256:abc"

    monkeypatch.setattr(local_models, "local_provider", lambda *args, **kwargs: (_Ready(), ""))

    cli.main()

    out = capsys.readouterr().out
    assert "Matching of findings: local model nomic-embed-text:v1.5@sha256:abc" in out
    assert "Type 'yes' or 'no'" not in out  # no download question in the first start
    with connect(db) as conn:
        assert embedding_settings.read_choice(conn) == "local"


def test_setup_keeps_the_present_matching_default_and_names_the_command(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """Without a local model nothing is answered for the user: matching stays deterministic."""
    db = _cli(tmp_path, monkeypatch, ["setup"], tty=True, answers=("", "", "n"))
    monkeypatch.setattr(discovery, "collect", lambda *args, **kwargs: _setup_snapshot())
    monkeypatch.setattr(discovery, "save_snapshot", lambda *args, **kwargs: 1)
    monkeypatch.setattr("agi_maestro.backends.registry.default_backends",
                        lambda *args, **kwargs: [ClaudeBackend(executable="/opt/bin/claude")])

    cli.main()

    out = capsys.readouterr().out
    assert "Matching of findings: deterministic" in out
    with connect(db) as conn:
        assert embedding_settings.read_choice(conn) is None  # unanswered: `embeddings set` still asks


def test_setup_writes_the_chosen_backend_and_model(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """The choice writes config.toml directly with no extra write confirmation."""
    _cli(tmp_path, monkeypatch, ["setup"], tty=True, answers=("1", "2", "n"))
    snapshot = _snapshot(discoveries=[_installed("claude", logged_in=True)],
                         models=[_model("claude", "opus"), _model("claude", "sonnet")])
    monkeypatch.setattr(discovery, "collect", lambda *args, **kwargs: snapshot)
    monkeypatch.setattr(discovery, "save_snapshot", lambda *args, **kwargs: 1)
    monkeypatch.setattr("agi_maestro.backends.registry.default_backends",
                        lambda *args, **kwargs: [ClaudeBackend(executable="/opt/bin/claude")])

    cli.main()

    assert paths.load_config(paths.config_path())["advisor"] == {"backend": "claude", "model": "sonnet"}
    out = capsys.readouterr().out
    assert "1  claude" in out and "Recommended: 1" in out
    assert "Settings > Advisor" in out and "agimaestro advisor set" in out


def test_setup_writes_nothing_when_the_user_picks_none(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    """`none` sets nobody, and the wizard goes on to the steps that do not need an advisor."""
    _cli(tmp_path, monkeypatch, ["setup"], tty=True, answers=("none", "n"))
    snapshot = _snapshot(discoveries=[_installed("claude")], models=[_model("claude", "opus")])
    monkeypatch.setattr(discovery, "collect", lambda *args, **kwargs: snapshot)
    monkeypatch.setattr(discovery, "save_snapshot", lambda *args, **kwargs: 1)
    monkeypatch.setattr("agi_maestro.backends.registry.default_backends",
                        lambda *args, **kwargs: [ClaudeBackend(executable="/opt/bin/claude")])

    cli.main()

    assert "No advisor chosen" in capsys.readouterr().out
    assert not paths.config_path().exists()


def test_setup_offers_the_registration_of_a_registration_backend(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["setup"], tty=True, answers=("1", "", "n", "n"))
    snapshot = _snapshot(discoveries=[_installed("vibe", logged_in=True)],
                         models=[_model("vibe", "zai-glm-5-3-flash")])
    monkeypatch.setattr(discovery, "collect", lambda *args, **kwargs: snapshot)
    monkeypatch.setattr(discovery, "save_snapshot", lambda *args, **kwargs: 1)
    monkeypatch.setattr("agi_maestro.backends.registry.default_backends",
                        lambda *args, **kwargs: [VibeBackend(executable="/opt/bin/vibe")])
    registered: list[tuple[str, str]] = []
    monkeypatch.setattr(cli, "mcp_register_command",
                        lambda kind, name, **kwargs: registered.append((kind, name)))

    cli.main()

    assert paths.load_config(paths.config_path())["advisor"] == {"backend": "vibe"}
    assert registered == []  # the user answered no


def test_setup_json_prints_one_document_with_the_registration(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    # The advisor, its model, the registration offer, `mcp register`'s own confirmation, the login entry.
    _cli(tmp_path, monkeypatch, ["setup", "--json"], tty=True,
         answers=("1", "", "y", "y", "n"))
    snapshot = _snapshot(discoveries=[_installed("vibe", logged_in=True)],
                         models=[_model("vibe", "zai-glm-5-3-flash")])
    monkeypatch.setattr(discovery, "collect", lambda *args, **kwargs: snapshot)
    monkeypatch.setattr(discovery, "save_snapshot", lambda *args, **kwargs: 1)
    monkeypatch.setattr("agi_maestro.backends.registry.default_backends",
                        lambda *args, **kwargs: [VibeBackend(executable="/opt/bin/vibe")])
    runner = _RecordingRunner()
    monkeypatch.setattr(cli, "MCP_CLIENT_RUNNER", runner)
    monkeypatch.setattr(cli, "MCP_CLIENT_BACKEND", lambda kind: VibeBackend(executable="/opt/bin/vibe"))

    cli.main()

    out = capsys.readouterr().out
    payload = json.loads(out)  # two documents on stdout would not parse as one
    assert payload["advisor"] == {"backend": "vibe"}
    assert payload["projects"] == []
    assert payload["mcp_registration"]["client"] == "vibe"
    assert payload["mcp_registration"]["client_id"].startswith("MCPC-")
    assert [step["name"] for step in payload["steps"]][:2] == ["AGENT CLIs", "ADVISOR"]
    assert [argv[:3] for argv, _ in runner.calls] == [
        [str(Path("/opt/bin/vibe")), "mcp", "remove"],
        [str(Path("/opt/bin/vibe")), "mcp", "add"],
    ]


# --- advisor show --------------------------------------------------------------------------------------------------

def test_advisor_show_without_an_advisor_says_so(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["advisor", "show"])
    monkeypatch.setattr(paths, "load_config", lambda path=None: {})
    monkeypatch.setattr(discovery, "latest_snapshot", lambda *args, **kwargs: None)

    cli.main()

    assert "No advisor is set" in capsys.readouterr().out


def test_advisor_show_json_reports_the_candidate_and_its_quota(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["advisor", "show", "--json"])
    monkeypatch.setattr(paths, "load_config", lambda path=None: {"advisor": {"backend": "claude", "model": "opus"}})
    monkeypatch.setattr(advisor, "default_advisor_supports", lambda: {"claude": _support()})
    monkeypatch.setattr(discovery, "latest_snapshot",
                        lambda *args, **kwargs: _snapshot(
                            discoveries=[_installed("claude")], models=[_model("claude", "opus")],
                            quota=[("claude", QuotaReading(pool="claude", percent_left=88.0, source="claude"))]))

    cli.main()

    payload = json.loads(capsys.readouterr().out)
    assert payload["backend"] == "claude" and payload["model"] == "opus"
    assert payload["candidate"] is True and payload["reason"] is None
    assert payload["quota"] == [{"pool": "claude", "percent_left": 88.0, "resets_at": None, "source": "claude"}]
    assert payload["snapshot_taken_at"] == "2026-11-29T10:00:00.000000Z"


# --- advisor set ---------------------------------------------------------------------------------------------------

def test_advisor_set_refuses_without_a_terminal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["advisor", "set", "--backend", "claude"], tty=False)
    monkeypatch.setattr(advisor, "default_advisor_supports", lambda: {"claude": _support()})
    monkeypatch.setattr(discovery, "latest_snapshot",
                        lambda *args, **kwargs: _snapshot(discoveries=[_installed("claude")],
                                                          models=[_model("claude", "opus")]))

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 3
    assert not paths.config_path().exists()


def test_advisor_set_refuses_under_the_advisor(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["advisor", "set", "--backend", "claude"], tty=True, typed="ADVISOR claude")
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    monkeypatch.setattr(advisor, "default_advisor_supports", lambda: {"claude": _support()})
    monkeypatch.setattr(discovery, "latest_snapshot",
                        lambda *args, **kwargs: _snapshot(discoveries=[_installed("claude")],
                                                          models=[_model("claude", "opus")]))

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 3
    assert not paths.config_path().exists()


def test_advisor_set_refuses_under_the_advisor_before_the_candidate_check(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["advisor", "set", "--backend", "claude"], tty=True, typed="ADVISOR claude")
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    monkeypatch.setattr(advisor, "default_advisor_supports", lambda: {"claude": _support()})
    monkeypatch.setattr(discovery, "latest_snapshot",
                        lambda *args, **kwargs: _snapshot(discoveries=[Discovery(backend="claude", installed=False)]))

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 3  # the advisor guard, not the candidate refusal (4)
    assert not paths.config_path().exists()


def test_advisor_set_refuses_a_non_candidate_and_names_the_reason(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["advisor", "set", "--backend", "claude"], tty=True, typed="ADVISOR claude")
    monkeypatch.setattr(advisor, "default_advisor_supports", lambda: {"claude": _support()})
    monkeypatch.setattr(discovery, "latest_snapshot",
                        lambda *args, **kwargs: _snapshot(discoveries=[Discovery(backend="claude", installed=False)]))

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 4
    assert "not installed" in str(raised.value)
    assert not paths.config_path().exists()


def test_advisor_set_writes_the_table(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                      capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["advisor", "set", "--backend", "claude", "--model", "opus"],
         tty=True, typed="ADVISOR claude")
    monkeypatch.setattr(advisor, "default_advisor_supports", lambda: {"claude": _support()})
    monkeypatch.setattr(discovery, "latest_snapshot",
                        lambda *args, **kwargs: _snapshot(discoveries=[_installed("claude")],
                                                          models=[_model("claude", "opus")]))

    cli.main()

    assert paths.load_config(paths.config_path())["advisor"] == {"backend": "claude", "model": "opus"}
    assert "Advisor set to claude" in capsys.readouterr().out


def test_advisor_set_refuses_a_model_of_another_backend(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["advisor", "set", "--backend", "claude", "--model", "codex:gpt-6-luna"],
         tty=True, typed="ADVISOR claude")
    monkeypatch.setattr(advisor, "default_advisor_supports", lambda: {"claude": _support()})
    monkeypatch.setattr(discovery, "latest_snapshot",
                        lambda *args, **kwargs: _snapshot(discoveries=[_installed("claude")],
                                                          models=[_model("claude", "opus")]))

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 1
    assert "belongs to backend" in str(raised.value)


# --- ask -----------------------------------------------------------------------------------------------------------

def test_ask_without_an_advisor_exits_three(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _cli(tmp_path, monkeypatch, ["ask", "why?"])
    monkeypatch.setattr(paths, "load_config", lambda path=None: {})

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 3
    assert "no advisor is set: run `agimaestro setup`" in str(raised.value)


def test_ask_json_prints_the_documented_shape(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                              capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["ask", "why?", "--json"])
    turn = advisor.AdvisorTurn(turn_id="TURN-1", created_at="2026-11-29T10:00:00+00:00", backend="claude",
                               model="opus", question="why?", answer="because", status="OK")
    monkeypatch.setattr(advisor, "ask", lambda *args, **kwargs: turn)

    cli.main()

    assert json.loads(capsys.readouterr().out) == {
        "turn_id": "TURN-1", "answer": "because", "backend": "claude", "model": "opus", "status": "OK",
    }


def test_ask_that_fails_exits_one(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                  capsys: pytest.CaptureFixture[str]) -> None:
    _cli(tmp_path, monkeypatch, ["ask", "why?"])
    turn = advisor.AdvisorTurn(turn_id="TURN-1", created_at="2026-11-29T10:00:00+00:00", backend="claude",
                               model=None, question="why?", answer="", status="FAILED", error="the CLI refused")
    monkeypatch.setattr(advisor, "ask", lambda *args, **kwargs: turn)

    with pytest.raises(SystemExit) as raised:
        cli.main()

    assert raised.value.code == 1
    assert "FAILED" in str(raised.value)


def test_ask_for_a_flag_backend_issues_and_revokes_a_token_and_records_a_turn(tmp_path: Path) -> None:
    db = _db(tmp_path)
    runner = _RecordingRunner(db_path=db, stdout=CLAUDE_STREAM)
    backend = ClaudeBackend(executable="/opt/bin/claude")

    turn = advisor.ask(
        "What is broken?",
        db_path=db,
        app_home=tmp_path,
        config={"advisor": {"backend": "claude", "model": "opus"}},
        timeout_seconds=30,
        runner=runner,
        backend=backend,
        executable="/opt/bin/claude",
        cwd=tmp_path,
    )

    assert turn.status == "OK"
    assert turn.answer == "Two findings."
    assert (turn.backend, turn.model) == ("claude", "opus")
    assert turn.tool_calls == ({"name": "Read", "input": {"file_path": "src/app.py"}},)
    assert turn.cost_usd == 0.03

    # The token was live during the run, and revoked after it.
    assert runner.token_checks == [True]
    assert mcp_auth.active_kinds(db) == frozenset()
    rows = mcp_auth.list_clients(db)
    assert [row["kind"] for row in rows] == ["advisor-session"]
    assert rows[0]["revoked_at"] is not None

    # The private MCP configuration and the instructions file existed during the run and are gone after it.
    assert runner.config_paths and not runner.config_paths[0].exists()
    assert runner.instructions_paths and not runner.instructions_paths[0].exists()
    assert "AGI Maestro advisor" in runner.instructions_texts[0]
    document = runner.config_documents[0]
    assert document["mcpServers"]["agi-maestro"]["command"] == sys.executable
    assert document["mcpServers"]["agi-maestro"]["args"] == ["-P", "-m", "agi_maestro", "mcp-serve"]

    # The CLI ran as the advisor, in the current directory, under a timeout.
    argv, kwargs = runner.calls[0]
    assert argv[:3] == ["/opt/bin/claude", "-p", "What is broken?"]
    assert kwargs["env"]["AGI_MAESTRO_ROLE"] == "advisor"
    assert kwargs["cwd"] == str(tmp_path)
    assert kwargs["timeout"] == 30
    assert kwargs["shell"] is False

    # The turn is stored, and reads back as it was written.
    stored = advisor.get_turn(db, turn.turn_id)
    assert stored is not None
    assert (stored.question, stored.answer, stored.status) == ("What is broken?", "Two findings.", "OK")
    assert stored.tool_calls == turn.tool_calls
    assert advisor.list_turns(db)[0].turn_id == turn.turn_id


def test_ask_bounds_the_run_by_the_timeout_and_lets_the_token_outlive_it(tmp_path: Path) -> None:
    db = _db(tmp_path)
    seen: dict[str, Any] = {}

    def runner(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        seen["timeout"] = kwargs["timeout"]
        seen["expires_at"] = mcp_auth.list_clients(db)[0]["expires_at"]
        return subprocess.CompletedProcess(argv, 0, stdout=CLAUDE_STREAM, stderr="")

    moment = datetime(2026, 11, 29, 10, 0, tzinfo=timezone.utc)
    advisor.ask("hi", db_path=db, app_home=tmp_path, config={"advisor": {"backend": "claude"}},
                timeout_seconds=30, runner=runner, backend=ClaudeBackend(executable="/opt/bin/claude"),
                executable="/opt/bin/claude", cwd=tmp_path, now=moment)

    # The run is bounded by --timeout itself, not by --timeout plus a grace the message never mentions.
    assert seen["timeout"] == 30
    expires = datetime.fromisoformat(seen["expires_at"])
    assert expires == moment + timedelta(seconds=30 + advisor.SUBPROCESS_TIMEOUT_GRACE_SECONDS)
    assert expires > moment + timedelta(seconds=seen["timeout"])  # the token outlives the run


def test_ask_does_not_revoke_a_token_that_was_never_issued(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    revoked: list[str] = []

    def refuse(*args: Any, **kwargs: Any) -> Any:
        raise RuntimeError("the database is locked")

    monkeypatch.setattr(mcp_auth, "issue_token", refuse)
    monkeypatch.setattr(mcp_auth, "revoke", lambda path, name: revoked.append(name) or 0)

    with pytest.raises(RuntimeError, match="the database is locked"):
        advisor.ask("hi", db_path=db, app_home=tmp_path, config={"advisor": {"backend": "claude"}},
                    runner=_RecordingRunner(), backend=ClaudeBackend(executable="/opt/bin/claude"),
                    executable="/opt/bin/claude", cwd=tmp_path)

    assert revoked == []  # the issuing error is the one the caller sees, not a revoke of a token that never existed


def test_ask_for_a_registration_backend_without_a_registration_exits_three(tmp_path: Path) -> None:
    db = _db(tmp_path)
    runner = _RecordingRunner()

    with pytest.raises(NeedsHuman) as raised:
        advisor.ask("hi", db_path=db, app_home=tmp_path, config={"advisor": {"backend": "vibe"}},
                    runner=runner, backend=VibeBackend(executable="/opt/bin/vibe"),
                    executable="/opt/bin/vibe", cwd=tmp_path)

    assert raised.value.code == 3
    assert "agimaestro mcp register --client vibe" in str(raised.value)
    assert runner.calls == []
    assert advisor.list_turns(db) == []


def test_a_question_asked_in_a_repository_with_agent_configuration_runs_elsewhere(tmp_path: Path) -> None:
    """`agimaestro ask` in a project folder: agy would load that project's hooks and servers (ADR 0026 §2)."""
    db = _db(tmp_path)
    mcp_auth.issue_token(db, name="agy", kind="agy")
    project = tmp_path / "project"
    (project / "_agents").mkdir(parents=True)
    seen: list[tuple[Path, bool]] = []

    class Runner(_RecordingRunner):
        def __call__(self, argv: list[str], **kwargs: Any) -> Any:
            folder = Path(kwargs["cwd"])
            seen.append((folder, folder.is_dir() and not any(folder.iterdir())))
            return super().__call__(argv, **kwargs)

    runner = Runner(stdout="the answer\n")
    turn = advisor.ask("hi", db_path=db, app_home=tmp_path, config={"advisor": {"backend": "agy"}}, runner=runner,
                       backend=AgyBackend(), executable="/opt/bin/agy", cwd=project)

    assert turn.status == "OK"
    folder, empty = seen[0]
    assert empty and project not in (folder, *folder.parents)
    assert not folder.exists()  # it goes with the turn
    assert f"The question was asked in {project}" in runner.calls[0][0][2]

    (project / "_agents").rmdir()
    advisor.ask("hi", db_path=db, app_home=tmp_path, config={"advisor": {"backend": "agy"}}, runner=runner,
                backend=AgyBackend(), executable="/opt/bin/agy", cwd=project)
    assert seen[1][0] == project  # without such a folder the turn works where it was asked


def test_ask_for_a_registration_backend_runs_the_one_shot_command(tmp_path: Path) -> None:
    db = _db(tmp_path)
    mcp_auth.issue_token(db, name="vibe", kind="vibe")
    runner = _RecordingRunner(stdout="the answer\n")

    turn = advisor.ask("hi", db_path=db, app_home=tmp_path, config={"advisor": {"backend": "vibe"}},
                       runner=runner, backend=VibeBackend(executable="/opt/bin/vibe"),
                       executable="/opt/bin/vibe", cwd=tmp_path)

    assert turn.status == "OK" and turn.answer == "the answer"
    argv, kwargs = runner.calls[0]
    assert argv[:2] == ["/opt/bin/vibe", "-p"]
    assert "AGI Maestro advisor" in argv[2] and argv[2].endswith("hi")
    assert kwargs["env"]["AGI_MAESTRO_ROLE"] == "advisor"
    # A registration backend gets no token of its own: its registration carries one.
    assert [row["kind"] for row in mcp_auth.list_clients(db)] == ["vibe"]


def test_ask_reports_a_timeout_as_a_failed_turn(tmp_path: Path) -> None:
    db = _db(tmp_path)

    def timeout(argv: list[str], **kwargs: Any) -> subprocess.CompletedProcess:
        raise subprocess.TimeoutExpired(argv, kwargs.get("timeout", 1))

    turn = advisor.ask("hi", db_path=db, app_home=tmp_path, config={"advisor": {"backend": "claude"}},
                       timeout_seconds=5, runner=timeout, backend=ClaudeBackend(executable="/opt/bin/claude"),
                       executable="/opt/bin/claude", cwd=tmp_path)

    assert turn.status == "TIMEOUT"
    assert "timed out" in turn.error
    assert mcp_auth.active_kinds(db) == frozenset()  # the token is revoked even when the run times out


def test_ask_refuses_an_empty_question(tmp_path: Path) -> None:
    db = _db(tmp_path)

    with pytest.raises(SystemExit) as raised:
        advisor.ask("   ", db_path=db, app_home=tmp_path, config={"advisor": {"backend": "claude"}},
                    runner=_RecordingRunner(), backend=ClaudeBackend(executable="/opt/bin/claude"),
                    executable="/opt/bin/claude", cwd=tmp_path)

    assert raised.value.code == 1


# --- the quota every claude turn reports for free --------------------------------------------------------------
#
# A claude stream carries the pool's windows on its own (`rate_limit_event`), so a turn that ran on it knows the quota
# without reading anything else. Both ways the advisor runs the CLI store it: `ask` (subprocess.run) and the panel turn
# (Popen, line by line).

QUOTA_STREAM = "\n".join([
    json.dumps({"type": "system", "subtype": "init", "model": "claude-opus-4-5-20251101"}),
    json.dumps({"type": "rate_limit_event", "rate_limit_info": {"status": "allowed", "unifiedWindows": {
        "five_hour": {"utilization": 0.58, "resetsAt": 1798146600, "status": "allowed"},
        "seven_day": {"utilization": 0.25, "resetsAt": 1798538400, "status": "allowed"},
    }}}),
    json.dumps({"type": "result", "subtype": "success", "result": "Two findings.", "total_cost_usd": 0.03}),
])


class _FinishedProcess:
    """A stand-in for `subprocess.Popen`: the stream a test wrote, as the lines the panel would read."""

    def __init__(self, stream: str) -> None:
        self.stdout = iter(stream.splitlines(keepends=True))
        self.stderr = iter(())
        self.returncode = 0
        self.pid = 4242
        self.killed = False

    def poll(self) -> int:
        return int(self.returncode)

    def wait(self, timeout: float | None = None) -> int:
        return int(self.returncode)

    def kill(self) -> None:
        self.killed = True
        self.returncode = -9


def _quota_samples(db: Path) -> list[tuple[Any, ...]]:
    with connect(db) as conn:
        return [
            tuple(row)
            for row in conn.execute(
                "SELECT pool, window, percent_left, source FROM quota_samples ORDER BY window"
            ).fetchall()
        ]


def test_ask_stores_the_quota_the_claude_stream_reported(tmp_path: Path) -> None:
    db = _db(tmp_path)
    runner = _RecordingRunner(db_path=db, stdout=QUOTA_STREAM)

    turn = advisor.ask(
        "What is broken?",
        db_path=db,
        app_home=tmp_path,
        config={"advisor": {"backend": "claude", "model": "opus"}},
        timeout_seconds=30,
        runner=runner,
        backend=ClaudeBackend(executable="/opt/bin/claude"),
        executable="/opt/bin/claude",
        cwd=tmp_path,
    )

    assert turn.status == "OK"
    assert [(pool, window, percent, source) for pool, window, percent, source in _quota_samples(db)] == [
        ("claude", "5h", 42.0, "claude stream"),
        ("claude", "weekly", 75.0, "claude stream"),
    ]


def test_a_panel_turn_stores_the_quota_its_stream_reported_while_it_ran(tmp_path: Path) -> None:
    db = _db(tmp_path)
    conversation = advisor.create_conversation(db)

    turn = advisor.panel_turn(
        "what is broken?",
        db_path=db,
        app_home=tmp_path,
        session_id=conversation.session_id,
        config={"advisor": {"backend": "claude"}},
        backend=ClaudeBackend(executable="/opt/bin/claude"),
        executable="/opt/bin/claude",
        cwd=tmp_path,
        popen=lambda argv, **kwargs: _FinishedProcess(QUOTA_STREAM),
        killer=lambda proc: None,
    )

    assert turn.status == "OK"
    assert [row[1] for row in _quota_samples(db)] == ["5h", "weekly"]
    assert {row[0] for row in _quota_samples(db)} == {"claude"}
