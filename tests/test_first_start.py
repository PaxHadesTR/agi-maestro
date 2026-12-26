"""Real-output tests for the rewritten `agimaestro setup` wizard and `cli_text.table` width fitting.

Covers: 80-column terminal fitting, piped tables, no CLI installed, one CLI, free Codex next to Claude Pro,
existing advisor, MCP registration conflict with another installation, login entry of another installation,
Ctrl+C in the middle, --yes, and --json.
"""

from __future__ import annotations

import builtins
import json
import os
import shutil
import sys
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import cli, cli_text, discovery, first_start, gui_auth, local_models, osplatform, paths
from agi_maestro.advisor import AdvisorCandidate
from agi_maestro.advisor_settings import AdvisorSettings
from agi_maestro.backends.base import (
    AdvisorSupport,
    AdvisorTurnResult,
    Discovery,
    InstructionsMode,
    McpAttach,
    ModelInfo,
    QuotaReading,
)


def _support(attach: McpAttach = McpAttach.FLAG) -> AdvisorSupport:
    return AdvisorSupport(
        mcp_attach=attach,
        instructions=InstructionsMode.INITIAL_PROMPT,
        interactive_command=lambda **kw: ["cli"],
        one_shot_command=lambda **kw: ["cli"],
        parse_one_shot=lambda out, err, rc: AdvisorTurnResult(),
    )


class _StubBackend:
    def __init__(self, name: str, attach: McpAttach = McpAttach.FLAG) -> None:
        self.name = name
        self._support = _support(attach)

    def advisor_support(self) -> AdvisorSupport:
        return self._support


def _snapshot(
    discoveries: list[Discovery],
    models: list[ModelInfo] | None = None,
    quota: list[tuple[str, QuotaReading]] | None = None,
) -> discovery.Snapshot:
    host = discovery.HostFacts(os="windows", cpu_count=8, memory_bytes=16 * 1024 ** 3, gpus=[], data_dir="C:/data")
    return discovery.Snapshot(
        taken_at="2026-12-24T12:00:00Z",
        host=host,
        discoveries=discoveries,
        models=models or [],
        quota=quota or [],
        eligibility=[],
        capabilities={},
    )


def _model(backend: str, slug: str) -> ModelInfo:
    return ModelInfo(ref=f"{backend}:{slug}", provider_model_id=slug, family="unknown", line=slug)


def _setup_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    snapshot: discovery.Snapshot,
    backends: list[_StubBackend],
    answers: tuple[str | None, ...] = (),
    configured: AdvisorSettings | None = None,
    autostart_state: tuple[bool, str | None] = (False, None),
    existing_mcp_home: str | None = None,
    terminal_cols: int = 80,
) -> dict[str, Any]:
    home = tmp_path / "home"
    db = home / "database" / "auditor.db"
    cli.initialize(db)
    monkeypatch.setattr(cli, "APP_HOME", home)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "JSONL_PATH", home / "logs" / "audit-events.jsonl")
    monkeypatch.setattr(paths, "config_path", lambda env=None: tmp_path / "config" / "config.toml")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(shutil, "get_terminal_size", lambda fallback=(80, 24): os.terminal_size((terminal_cols, 24)))

    queue = list(answers)

    def fake_input(prompt: str = "") -> str:
        if not queue:
            raise AssertionError(f"wizard asked an unexpected question: {prompt!r}")
        value = queue.pop(0)
        if value is None:
            raise KeyboardInterrupt()
        return value

    monkeypatch.setattr(builtins, "input", fake_input)
    monkeypatch.setattr("agi_maestro.backends.registry.default_backends", lambda *a, **kw: list(backends))
    monkeypatch.setattr(discovery, "collect", lambda *a, **kw: snapshot)
    monkeypatch.setattr(discovery, "save_snapshot", lambda *a, **kw: 1)

    written: list[AdvisorSettings] = []
    monkeypatch.setattr(cli, "write_advisor_table",
                        lambda settings: written.append(settings) or tmp_path / "config" / "config.toml")
    monkeypatch.setattr(cli, "advisor_settings", lambda: configured or AdvisorSettings())
    monkeypatch.setattr(first_start, "_existing_mcp_home", lambda backend, home_path: existing_mcp_home)

    monkeypatch.setattr(cli, "_launch_models_setup",
                        lambda ensure=None: {"status": "STARTED", "job_id": "JOB-1", "deduplicated": False,
                                             "log_path": str(home / "logs" / "job-JOB-1.log")})
    monkeypatch.setattr(local_models, "local_provider", lambda *a, **kw: (None, "no local model"))
    monkeypatch.setattr(cli, "_require_human_terminal", lambda verb: None)
    monkeypatch.setattr(cli, "_data_dir_redirect", lambda home_path=None: None)
    monkeypatch.setattr(cli, "_engine_autostart_entry", lambda home_path=None: {"entry": "agi-maestro"})
    monkeypatch.setattr(osplatform, "autostart_plan",
                        lambda entry: {"platform": "windows", "entry": "\\AGIMaestro\\Engine"})
    monkeypatch.setattr(first_start, "_autostart_state", lambda home_path, entry, plan: autostart_state)

    installs: list[Any] = []
    monkeypatch.setattr(cli, "install_engine_autostart",
                        lambda entry, plan, **kw: installs.append(kw) or {"status": "INSTALLED",
                                                                          "autostart": {"entry": plan["entry"]}})
    monkeypatch.setattr(gui_auth, "ensure_setup_token", lambda home_path: "tok123")
    opened: list[str] = []
    monkeypatch.setattr(first_start, "open_browser", lambda url: opened.append(url) or True)

    def ensure(home_path: Any, **kw: Any) -> dict[str, Any]:
        return {"pid": 1234, "started": True, "version": "0.1.0", "api_port": 8765}

    return {"home": home, "db": db, "ensure": ensure, "written": written, "installs": installs, "opened": opened}


# --- cli_text.table -------------------------------------------------------------------------------------------------

def test_table_fits_80_columns_with_long_cells_and_priorities() -> None:
    rendered = cli_text.table(
        ("id", "severity", "where", "title"),
        [("F-0001", "HIGH", "src/very/deep/nested/package/module_name.py:123-145",
          "SQL injection through unsanitized user query parameter in search endpoint")],
        width=80,
        priorities=(2, 2, 0, 0),
    )
    lines = rendered.splitlines()
    assert all(len(line) <= 80 for line in lines), f"line exceeded 80 cols: {lines}"
    assert "F-0001" in lines[2] and "HIGH" in lines[2]
    assert "\u2026" in lines[2]


def test_table_piped_output_is_not_truncated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    long_title = "A" * 120
    rendered = cli_text.table(("id", "title"), [("1", long_title)])
    assert long_title in rendered
    assert "\u2026" not in rendered


def test_table_caps_width_at_160_even_in_wide_terminal(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(shutil, "get_terminal_size", lambda fallback=(80, 24): os.terminal_size((240, 40)))
    rendered = cli_text.table(("id", "detail"), [("1", "X" * 200)])
    assert all(len(line) <= 160 for line in rendered.splitlines())


def test_all_cli_text_tables_fit_80_columns_when_tty(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(shutil, "get_terminal_size", lambda fallback=(80, 24): os.terminal_size((80, 24)))
    doc = {
        "project_key": "very-long-project-key-name",
        "findings": [{
            "finding_id": "F-2026-00001",
            "severity": "CRITICAL",
            "verification_status": "VERIFIED",
            "check_id": "security.sql_injection.unparameterized_query",
            "file_path": "src/agi_maestro/very/long/path/to/service_handler.py",
            "line_start": 412,
            "title": "Unsanitized user input concatenated directly into SQL query string",
        }],
    }
    text = cli_text.format_findings(doc)
    table_lines = [line for line in text.splitlines() if not line.startswith(("Findings of", "Next:"))]
    assert all(len(line) <= 80 for line in table_lines)


# --- wizard scenarios -----------------------------------------------------------------------------------------------

def test_setup_80_columns_one_cli_and_no_project_or_audit_step(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    snap = _snapshot(
        discoveries=[Discovery(backend="claude", installed=True, version="2.1.45-very-long-build-tag",
                               logged_in=True, plan="pro")],
        models=[_model("claude", "opus"), _model("claude", "sonnet"), _model("claude", "haiku")],
        quota=[("claude", QuotaReading(pool="claude", percent_left=42.0, window="7d", source="claude"))],
    )
    env = _setup_env(tmp_path, monkeypatch, snapshot=snap, backends=[_StubBackend("claude")],
                     answers=("", "", "y"))

    doc = first_start.run(home=env["home"], db_path=env["db"], ensure=env["ensure"])
    out = capsys.readouterr().out

    # Step 1 table fits in 80 columns and shows plan.
    assert "cli" in out and "Pro" in out
    table_section = out.split("1 AGENT CLIs")[1].split("2 ADVISOR")[0]
    assert all(len(line) <= 80 for line in table_section.splitlines())
    # Step 2 explains the advisor, uses numbered list (not a table), and writes without extra confirm.
    assert "chooses which model does which work" in out
    assert "signed in, Pro plan" in out and "42 % of the week left" in out
    assert "models: haiku, opus, sonnet" in " ".join(out.split())
    assert "Settings > Advisor" in out and "agimaestro advisor set" in out
    # Step 3 starts routing table without asking; Step 5 installs login entry on 'y'; Step 6 opens GUI.
    assert "about 5,000 tokens" in out
    assert len(env["installs"]) == 1
    assert env["opened"] == ["http://127.0.0.1:8765/ui/#setup=tok123"]
    assert "http://127.0.0.1:8765/ui/#setup=tok123" in out
    # No project or first-audit step; final screen has What now + terminal commands without --key/--path.
    assert "PROJECTS" not in out and "FIRST AUDIT" not in out
    assert "What now:" in out
    assert "Projects > Add project" in out
    assert "agimaestro register" in out and "--key" not in out and "agimaestro audit-now" in out
    assert doc["projects"] == []


def test_setup_no_cli_installed_stops_with_exit_3(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    snap = _snapshot(discoveries=[])
    env = _setup_env(tmp_path, monkeypatch, snapshot=snap, backends=[])

    with pytest.raises(SystemExit) as raised:
        first_start.run(home=env["home"], db_path=env["db"], ensure=env["ensure"])

    assert raised.value.code == 3
    out = capsys.readouterr().out
    assert "https://claude.com/claude-code" in out
    assert "https://antigravity.google" in out
    assert "What now:" not in out


def test_setup_recommends_claude_pro_over_free_codex(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    snap = _snapshot(
        discoveries=[
            Discovery(backend="claude", installed=True, version="2.1", logged_in=None, plan="pro"),
            Discovery(backend="codex", installed=True, version="0.5", logged_in=True, plan="free"),
        ],
        models=[_model("claude", "opus"), _model("codex", "gpt-5")],
        quota=[
            ("claude", QuotaReading(pool="claude", percent_left=42.0, window="7d", source="claude")),
            ("codex", QuotaReading(pool="codex", percent_left=100.0, window="7d", source="codex")),
        ],
    )
    env = _setup_env(tmp_path, monkeypatch, snapshot=snap,
                     backends=[_StubBackend("claude"), _StubBackend("codex")],
                     answers=("", "", "n"))

    doc = first_start.run(home=env["home"], db_path=env["db"], ensure=env["ensure"])
    out = capsys.readouterr().out

    assert "Recommended: 1 (claude:" in out
    assert doc["advisor"] == {"backend": "claude"}
    assert [s.backend for s in env["written"]] == ["claude"]


def test_setup_existing_advisor_and_finished_install_asks_only_change_it(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    snap = _snapshot(
        discoveries=[Discovery(backend="claude", installed=True, version="2.1", logged_in=True, plan="pro")],
        models=[_model("claude", "opus")],
    )
    # Only ONE answer (""): keeps existing advisor; login entry is already set so it asks nothing!
    env = _setup_env(tmp_path, monkeypatch, snapshot=snap, backends=[_StubBackend("claude")],
                     answers=("",), configured=AdvisorSettings(backend="claude", model="opus"),
                     autostart_state=(True, None))

    doc = first_start.run(home=env["home"], db_path=env["db"], ensure=env["ensure"])
    out = capsys.readouterr().out

    assert "Advisor is already set to claude (opus)." in out
    assert "(recommended)" in out
    assert "Start at login is already set" in out
    assert env["written"] == [] and env["installs"] == []
    assert doc["advisor"] == {"backend": "claude", "model": "opus"}


def test_setup_login_entry_of_another_installation_recommends_no(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    snap = _snapshot(
        discoveries=[Discovery(backend="claude", installed=True, version="2.1", logged_in=True, plan="pro")],
        models=[_model("claude", "opus")],
    )
    other = str(tmp_path / "other-installation")
    # Press Enter at login entry: default must be NO when another installation owns it!
    env = _setup_env(tmp_path, monkeypatch, snapshot=snap, backends=[_StubBackend("claude")],
                     answers=("", "", ""), autostart_state=(True, other))

    doc = first_start.run(home=env["home"], db_path=env["db"], ensure=env["ensure"])
    out = capsys.readouterr().out

    assert other in out
    assert "Choosing yes would replace it" in out
    assert "keep the other installation's login entry (recommended)" in out
    assert env["installs"] == []
    login_step = next(s for s in doc["steps"] if s["name"] == "START AT LOGIN")
    assert login_step["status"] == "SKIPPED"


def test_setup_mcp_registration_conflict_recommends_no_and_names_settings_file(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    snap = _snapshot(
        discoveries=[Discovery(backend="vibe", installed=True, version="2.4", logged_in=True)],
        models=[_model("vibe", "mistral-large-3")],
    )
    other = str(tmp_path / "other-home")
    # Enter for CLI, Enter for model, Enter for MCP (default is NO because of conflict!), 'n' for login.
    env = _setup_env(tmp_path, monkeypatch, snapshot=snap,
                     backends=[_StubBackend("vibe", McpAttach.REGISTRATION)],
                     answers=("", "", "", "n"), existing_mcp_home=other)
    registered: list[Any] = []
    monkeypatch.setattr(cli, "mcp_register_command", lambda *a, **kw: registered.append(a) or {})

    first_start.run(home=env["home"], db_path=env["db"], ensure=env["ensure"])
    out = capsys.readouterr().out

    assert other in out
    assert "config.toml" in out
    assert "keep the other installation's entry; the advisor answers without it (recommended)" in " ".join(out.split())
    assert registered == []


def test_setup_ctrl_c_in_the_middle_prints_saved_and_remaining(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    snap = _snapshot(
        discoveries=[Discovery(backend="claude", installed=True, version="2.1", logged_in=True, plan="pro")],
        models=[_model("claude", "opus")],
    )
    env = _setup_env(tmp_path, monkeypatch, snapshot=snap, backends=[_StubBackend("claude")],
                     answers=("", "", None))

    with pytest.raises(SystemExit) as raised:
        first_start.run(home=env["home"], db_path=env["db"], ensure=env["ensure"])

    assert raised.value.code == 130
    out = capsys.readouterr().out
    assert "Stopped. What is already saved is kept:" in out
    assert "2  ADVISOR" in out and "done: claude" in out
    assert "agimaestro gui" in out
    assert "What now:" not in out


def test_setup_yes_and_json_produce_one_valid_document(
        tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]) -> None:
    snap = _snapshot(
        discoveries=[Discovery(backend="claude", installed=True, version="2.1", logged_in=True, plan="pro")],
        models=[_model("claude", "opus")],
    )
    # --yes still asks the login entry question ("n" skips it).
    env = _setup_env(tmp_path, monkeypatch, snapshot=snap, backends=[_StubBackend("claude")],
                     answers=("n",))
    monkeypatch.setattr("agi_maestro.engine.runner.ensure_engine", env["ensure"])
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *a, **kw: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", "setup", "--yes", "--json"])

    cli.main()
    captured = capsys.readouterr()

    payload = json.loads(captured.out)
    assert set(payload) == {"steps", "advisor", "path", "mcp_registration", "embeddings", "projects", "engine"}
    assert payload["advisor"] == {"backend": "claude"}
    assert payload["projects"] == []
    assert payload["engine"]["pid"] == 1234
    assert any(s["name"] == "MATCHING OF FINDINGS" for s in payload["steps"])
    assert not any(s["name"] in ("PROJECTS", "FIRST AUDIT") for s in payload["steps"])


def test_the_wizards_prose_breaks_between_words(monkeypatch: pytest.MonkeyPatch) -> None:
    from agi_maestro import cli_text

    text = "  The advisor is the AI model that chooses which model does which work and answers your questions."
    link = "http://127.0.0.1:52059/ui/#setup=" + "x" * 60
    monkeypatch.setattr(cli_text, "_terminal_width", lambda width=None: 40)
    lines = cli_text.wrap(f"{text}\n{link}").split("\n")
    assert lines[-1] == link  # an address stays whole: it is there to be copied
    assert all(len(line) <= 40 and line.startswith("  ") for line in lines[:-1])
    assert " ".join(line.strip() for line in lines[:-1]) == text.strip()
    monkeypatch.setattr(cli_text, "_terminal_width", lambda width=None: None)  # piped
    assert cli_text.wrap(text) == text
