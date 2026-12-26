"""ADR 0019 §3.1-§3.2: an acting permission mode never exists without a usable workspace.

The owner must never reach a state where the advisor panel is unusable because a mode that acts is set while
``[advisor] workspace`` is empty or names a folder the advisor may not work in. This module pins the three surfaces
that keep that promise, and the one that keeps an existing bad configuration working:

- **the server, as the source of truth**: a ``config.set`` of ``advisor.permission_mode`` to an acting mode with no
  folder is refused at the preview and at the commit, a ``config.set`` of ``advisor.workspace`` that empties the list
  while an acting mode is set is refused, and so is a ``config.reset`` of the workspace; the refusal names the setting
  and says what to do instead;
- **the terminal's own writer**: ``advisor_settings.write_advisor_table`` refuses the same write, so ``advisor set``
  and ``setup`` cannot leave the file in that state either;
- **the panel's refusal**: ``POST /ui/api/advisor/conversations/<id>/turns`` answers ``409 workspace_required`` with a
  stable ``error`` code, a ``reason`` (``missing`` or ``invalid``) and the ``problems``, so the panel can say what is
  missing in the owner's language instead of showing the server's English sentence;
- **the state the panel reads on open**: ``GET /ui/api/advisor/state`` carries the folders and ``workspace_refused``
  (the listed folders the rule refuses, the same computation the 409's ``refused`` makes), so the notice — the
  ``missing`` one and the ``invalid`` one — is shown before the owner types anything;
- **a configuration already in the bad state**: it still loads, still answers the settings document, and every write
  that does not name the mode or the workspace still goes through, so the owner can fix it from the GUI.

Every test is hermetic: a ``tmp_path`` home, a throw-away ``config.toml``, an injected backend and no thread, no real
CLI, no Engine, no Docker and no network.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Mapping

import pytest

from agi_maestro import advisor, advisor_permissions, advisor_settings, gui_decisions, gui_settings, paths
from agi_maestro.backends.base import (
    AdvisorSupport,
    AdvisorTurnResult,
    AdvisorTurnStatus,
    InstructionsMode,
    McpAttach,
)
from agi_maestro.db import initialize
from agi_maestro.engine import api

# The modes the fake CLI lists, and the values it accepts for its own `--permission-mode`: the modern Claude CLI's
# names, so Manual and Auto both have a value to pass and Full is `bypassPermissions` (ADR 0020 §1).
LISTED_MODES: tuple[str, ...] = ("manual", "acceptEdits", "plan", "bypassPermissions", "auto")
MODE_VALUES: dict[str, tuple[str, ...]] = {
    "manual": ("default", "manual"),
    "auto": ("default", "manual"),
    "full": ("bypassPermissions",),
}


def _parse_ok(stdout: str, stderr: str, returncode: int) -> AdvisorTurnResult:
    return AdvisorTurnResult(status=AdvisorTurnStatus.OK, answer="the whole answer")


class _FakeBackend:
    """A backend that declares advisor support and starts nothing: the panel's own seam."""

    def __init__(self, *, name: str = "claude", executable: str = "/opt/bin/claude") -> None:
        self.name = name
        self._executable = executable
        self._support = AdvisorSupport(
            mcp_attach=McpAttach.FLAG,
            instructions=InstructionsMode.SYSTEM_PROMPT_FLAG,
            interactive_command=self._build,
            one_shot_command=self._build,
            parse_one_shot=_parse_ok,
            permission_mode_values=dict(MODE_VALUES),
            permission_modes=lambda: LISTED_MODES,
            acting_command=self._build,
            acting_env={"CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD": "0"},
        )

    def _build(self, **kwargs: Any) -> list[str]:
        return ["cli", "-p", str(kwargs.get("prompt") or "")]

    def advisor_support(self) -> AdvisorSupport:
        return self._support

    def advisor_executable(self) -> Path:
        return Path(self._executable)


def _write_config(path: Path, *, mode: str | None = None, workspace: tuple[Path, ...] = ()) -> None:
    """A throw-away ``config.toml`` naming the fake backend, and the mode and folders the test asks for."""
    path.parent.mkdir(parents=True, exist_ok=True)
    lines = ["[advisor]", 'backend = "claude"']
    if mode is not None:
        lines.append(f'permission_mode = "{mode}"')
    if workspace:
        lines.append("workspace = [" + ", ".join(json.dumps(str(folder)) for folder in workspace) + "]")
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")


@pytest.fixture(autouse=True)
def fake_cli(monkeypatch: pytest.MonkeyPatch) -> None:
    """The installed CLI is the fake one, so Manual, Auto and Full are offered as on a machine with Claude.

    Without it the settings screen offers Read alone (no CLI is installed in a test run), and a mode the CLI does not
    list is refused before the workspace rule is ever asked.
    """
    monkeypatch.setattr(gui_settings, "_advisor_support", lambda settings: _FakeBackend().advisor_support())


@pytest.fixture()
def home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A throw-away data directory and the ``config.toml`` the program reads, never the owner's own."""
    data = tmp_path / "home"
    data.mkdir()
    config_path = data / "config" / "config.toml"
    _write_config(config_path)
    monkeypatch.setattr(paths, "config_path", lambda env=None: config_path)
    return data


@pytest.fixture()
def folder(tmp_path: Path) -> Path:
    """A folder the owner may list: beside the data directory, not inside it."""
    path = tmp_path / "workspace"
    path.mkdir()
    return path


# --- 1. the server: the GUI's own write path -------------------------------------------------------------------------

def test_a_mode_that_acts_with_no_workspace_is_refused_by_the_settings_write() -> None:
    """``config.set advisor.permission_mode=auto`` with no folder is refused, and the reason says what to do."""
    config: dict[str, Any] = {"advisor": {"backend": "claude"}}
    spec = gui_settings.spec_for("advisor.permission_mode")

    for mode in advisor_permissions.ACTING_MODES:
        with pytest.raises(gui_settings.SettingsError) as refused:
            gui_settings.validate_setting(spec, mode, config)
        message = str(refused.value)
        assert message.startswith("advisor.permission_mode:")
        assert f"the '{mode}' permission mode needs `[advisor] workspace`" in message
        assert "switch the mode to read" in message
        assert "ADR 0019 §3.2" in message

    # Read needs no folder, so it is always accepted.
    assert gui_settings.validate_setting(spec, "read", config) == "read"


def test_emptying_the_workspace_while_a_mode_acts_is_refused(folder: Path) -> None:
    """Removing the last folder while an acting mode is set is the same bad state, and it is refused too."""
    config: dict[str, Any] = {
        "advisor": {"backend": "claude", "permission_mode": "auto", "workspace": [str(folder)]}
    }
    spec = gui_settings.spec_for("advisor.workspace")

    with pytest.raises(gui_settings.SettingsError) as refused:
        gui_settings.validate_setting(spec, [], config)
    assert str(refused.value).startswith("advisor.workspace:")
    assert "needs `[advisor] workspace`" in str(refused.value)

    # A folder the advisor may not work in is refused with the folder's own reason.
    with pytest.raises(gui_settings.SettingsError) as invalid:
        gui_settings.validate_setting(spec, ["relative"], config)
    assert "is not an absolute path" in str(invalid.value)

    # A usable folder is accepted, and so is the same list the file already holds.
    assert gui_settings.validate_setting(spec, [str(folder)], config) == [str(folder)]


def test_the_workspace_rule_reads_the_configuration_the_write_would_produce(folder: Path) -> None:
    """The mode and the folders are decided together: the write's own result is what is checked."""
    config: dict[str, Any] = {"advisor": {"backend": "claude", "permission_mode": "read"}}
    mode_spec = gui_settings.spec_for("advisor.permission_mode")
    workspace_spec = gui_settings.spec_for("advisor.workspace")

    # Read with no folder is fine; the folder can be added first, then the mode.
    assert gui_settings.validate_setting(mode_spec, "read", config) == "read"
    assert gui_settings.validate_setting(workspace_spec, [str(folder)], config) == [str(folder)]
    with_folder = {"advisor": {"backend": "claude", "workspace": [str(folder)]}}
    assert gui_settings.validate_setting(mode_spec, "full", with_folder) == "full"


def test_a_write_that_names_neither_key_keeps_a_bad_configuration_editable(folder: Path) -> None:
    """A configuration already in the bad state must stay fixable: only the two keys are held to the rule."""
    config: dict[str, Any] = {"advisor": {"backend": "claude", "permission_mode": "auto"}}

    # The document still builds, so the Settings screen shows the state instead of failing.
    document = gui_settings.settings_document(config)
    group = next(one for one in document["groups"] if one["table"] == "advisor")
    assert group["permission"]["permission_mode"] == "auto"
    assert group["permission"]["workspace"] == []

    # Every other key of the table is still writable, so the owner can change the backend or the card expiry.
    assert gui_settings.validate_setting(gui_settings.spec_for("advisor.card_expiry"), "1h", config) == "1h"
    assert gui_settings.validate_setting(gui_settings.spec_for("advisor.backend"), "claude", config) == "claude"


def test_a_reset_that_would_empty_the_workspace_is_refused(folder: Path) -> None:
    """``config.reset advisor.workspace`` is the same write as an empty list, so it is refused the same way."""
    config: dict[str, Any] = {
        "advisor": {"backend": "claude", "permission_mode": "manual", "workspace": [str(folder)]}
    }

    with pytest.raises(gui_settings.SettingsError) as refused:
        gui_settings.validate_reset(gui_settings.spec_for("advisor.workspace"), config)
    assert "needs `[advisor] workspace`" in str(refused.value)

    # Resetting the mode falls back to Read, which needs no folder.
    assert gui_settings.validate_reset(gui_settings.spec_for("advisor.permission_mode"), config) is None
    # A key that is not one of the two is never held to the rule.
    assert gui_settings.validate_reset(gui_settings.spec_for("advisor.card_expiry"), config) is None


def test_the_config_set_decision_refuses_the_write_at_the_preview(
    home: Path, folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``config.set`` is the GUI's write: the preview refuses it, so the owner never confirms a write that fails."""
    db_path = home / "database" / "agi-maestro.db"
    initialize(db_path)
    monkeypatch.setattr(gui_decisions, "_loaded_config", lambda *args: {"advisor": {"backend": "claude"}})

    with pytest.raises(gui_decisions.DecisionError) as refused:
        gui_decisions.validate(
            "config.set", {"key": "advisor.permission_mode", "value": "auto"}, db_path, home=home
        )
    assert "needs `[advisor] workspace`" in str(refused.value)

    # The folder first, then the mode: both are accepted, and the mode's write sees the folder.
    assert gui_decisions.validate(
        "config.set", {"key": "advisor.workspace", "value": [str(folder)]}, db_path, home=home
    ) == {"key": "advisor.workspace", "value": [str(folder)]}
    monkeypatch.setattr(
        gui_decisions,
        "_loaded_config",
        lambda *args: {"advisor": {"backend": "claude", "workspace": [str(folder)]}},
    )
    assert gui_decisions.validate(
        "config.set", {"key": "advisor.permission_mode", "value": "auto"}, db_path, home=home
    ) == {"key": "advisor.permission_mode", "value": "auto"}


def test_the_config_reset_decision_refuses_the_reset_at_the_preview(
    home: Path, folder: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """``config.reset`` of the workspace is refused at the preview, with the same reason."""
    db_path = home / "database" / "agi-maestro.db"
    initialize(db_path)
    monkeypatch.setattr(
        gui_decisions,
        "_loaded_config",
        lambda *args: {"advisor": {"backend": "claude", "permission_mode": "auto", "workspace": [str(folder)]}},
    )

    with pytest.raises(gui_decisions.DecisionError) as refused:
        gui_decisions.validate("config.reset", {"key": "advisor.workspace"}, db_path, home=home)
    assert "needs `[advisor] workspace`" in str(refused.value)

    # Resetting the mode is allowed: Read needs no folder.
    assert gui_decisions.validate(
        "config.reset", {"key": "advisor.permission_mode"}, db_path, home=home
    ) == {"key": "advisor.permission_mode"}


# --- 2. the terminal's own writer ------------------------------------------------------------------------------------

def test_the_terminal_writer_refuses_a_mode_that_acts_with_no_workspace(tmp_path: Path) -> None:
    """``advisor set`` and ``setup`` write through this function, so it refuses the same table."""
    config_path = tmp_path / "config.toml"
    _write_config(config_path)
    before = config_path.read_text(encoding="utf-8")

    with pytest.raises(advisor_settings.AdvisorConfigError) as refused:
        advisor_settings.write_advisor_table(
            advisor_settings.AdvisorSettings(backend="claude", permission_mode="auto"), config_path
        )
    assert "needs `[advisor] workspace`" in str(refused.value)
    assert config_path.read_text(encoding="utf-8") == before, "a refused write must leave the file as it was"

    # The folder and the mode together are accepted, and the file reads back as asked.
    advisor_settings.write_advisor_table(
        advisor_settings.AdvisorSettings(
            backend="claude", permission_mode="auto", workspace=(str(tmp_path),)
        ),
        config_path,
    )
    written = advisor_settings.AdvisorSettings.from_config(paths.load_config(config_path))
    assert written.mode == "auto"
    assert written.workspace_folders == (str(tmp_path),)


def test_the_terminal_writer_keeps_a_bad_configuration_writable(tmp_path: Path) -> None:
    """A writer that names neither the mode nor the workspace keeps the file as it is, so `advisor set` still works."""
    config_path = tmp_path / "config.toml"
    _write_config(config_path, mode="auto")

    advisor_settings.write_advisor_table(
        advisor_settings.AdvisorSettings(backend="claude", model="opus"), config_path
    )

    written = advisor_settings.AdvisorSettings.from_config(paths.load_config(config_path))
    assert written.model == "opus"
    assert written.mode == "auto", "the mode the owner set is kept, not reset to Read"
    assert written.workspace_folders == ()


# --- 3. the panel's refusal: the 409 payload -------------------------------------------------------------------------

def _server(home: Path) -> api.EngineApi:
    db_path = home / "database" / "agi-maestro.db"
    initialize(db_path)
    return api.EngineApi(home=home, db_path=db_path, advisor_launch={"backend": _FakeBackend()})


def test_the_workspace_refusal_carries_a_stable_code_and_a_reason(home: Path) -> None:
    """``409 workspace_required`` says whether the list is empty or names a folder the advisor may not use."""
    server = _server(home)
    session = server.sessions.create()
    conversation = advisor.create_conversation(server.db_path)
    _write_config(paths.config_path(), mode="auto")

    with pytest.raises(api.ApiError) as refused:
        server.advisor_start_turn(conversation.session_id, {"message": "what is broken?"}, session)

    assert refused.value.status == 409
    payload = refused.value.payload
    assert payload["error"] == "workspace_required"
    assert payload["reason"] == "missing"
    assert payload["mode"] == "auto"
    assert payload["problems"] == []
    assert payload["workspace"] == []
    assert "[advisor] workspace" in payload["message"]
    assert server._panel_turn is None, "a refused turn starts nothing"


def test_the_workspace_refusal_names_the_folders_it_refused(home: Path) -> None:
    """A folder the advisor may not work in is ``reason: invalid``, with the server's own problems."""
    server = _server(home)
    session = server.sessions.create()
    conversation = advisor.create_conversation(server.db_path)
    _write_config(paths.config_path(), mode="manual", workspace=(home / "database",))

    with pytest.raises(api.ApiError) as refused:
        server.advisor_start_turn(conversation.session_id, {"message": "what is broken?"}, session)

    payload = refused.value.payload
    assert payload["error"] == "workspace_required"
    assert payload["reason"] == "invalid"
    assert payload["workspace"] == [str(home / "database")]
    assert payload["problems"] and "data directory" in payload["problems"][0]
    # The panel names the refused folders by path, so the notice carries no English sentence (ADR 0019 §3.2).
    assert payload["refused"] == [str(home / "database")]


def test_the_state_carries_the_folders_so_the_panel_can_warn_before_a_send(home: Path, folder: Path) -> None:
    """``GET /ui/api/advisor/state`` answers the mode and the folders: the panel's notice needs no second read."""
    server = _server(home)
    session = server.sessions.create()

    _write_config(paths.config_path(), mode="auto")
    state = server.advisor_state(session)
    assert state["permission_mode"] == "auto"
    assert state["workspace"] == []

    _write_config(paths.config_path(), mode="auto", workspace=(folder,))
    state = server.advisor_state(session)
    assert state["workspace"] == [str(folder)]


def test_the_state_names_the_folders_the_rule_refuses(home: Path, folder: Path) -> None:
    """``workspace_refused`` is the state's own answer, so the panel warns on open and not only after a 409."""
    server = _server(home)
    session = server.sessions.create()

    # A folder the owner may list is not refused.
    _write_config(paths.config_path(), mode="manual", workspace=(folder,))
    state = server.advisor_state(session)
    assert state["workspace"] == [str(folder)]
    assert state["workspace_refused"] == []

    # The data directory itself is the folder the rule refuses, and the state names it by path alone.
    _write_config(paths.config_path(), mode="manual", workspace=(home / "database",))
    state = server.advisor_state(session)
    assert state["workspace"] == [str(home / "database")]
    assert state["workspace_refused"] == [str(home / "database")]

    # The list is the rule's answer, not the mode's: Read needs no folder, and the panel decides when it matters.
    _write_config(paths.config_path(), mode="read", workspace=(home / "database",))
    assert server.advisor_state(session)["workspace_refused"] == [str(home / "database")]


def test_the_state_and_the_409_name_the_same_refused_folders(home: Path) -> None:
    """One computation: the notice the panel shows on open names what the refused send would name."""
    server = _server(home)
    session = server.sessions.create()
    conversation = advisor.create_conversation(server.db_path)
    _write_config(paths.config_path(), mode="manual", workspace=(home / "database",))

    state = server.advisor_state(session)
    with pytest.raises(api.ApiError) as refused:
        server.advisor_start_turn(conversation.session_id, {"message": "what is broken?"}, session)

    assert refused.value.payload["reason"] == "invalid"
    assert state["workspace_refused"] == refused.value.payload["refused"] == [str(home / "database")]


def test_a_bad_configuration_does_not_take_the_engine_down(home: Path) -> None:
    """The Engine reads the table, the state and the settings document: none of them refuses the bad state."""
    server = _server(home)
    session = server.sessions.create()
    _write_config(paths.config_path(), mode="full")

    state = server.advisor_state(session)
    assert state["configured"] is True
    assert state["permission_mode"] == "full"
    assert state["workspace"] == []

    document = gui_settings.settings_document(paths.load_config(), home=home)
    group = next(one for one in document["groups"] if one["table"] == "advisor")
    assert group["permission"]["permission_mode"] == "full"
    assert group["permission"]["workspace"] == []


# --- 4. the catalogs and the front end ----------------------------------------------------------------

UI_ROOT = Path(__file__).resolve().parents[1] / "src" / "agi_maestro" / "ui"

# Every string this flow shows, in both catalogs: the settings card and the panel's notice.
WORKSPACE_KEYS: tuple[str, ...] = (
    "settings.advisorModeNeedsWorkspace",
    "settings.advisorModeWorkspacePathLabel",
    "settings.advisorModeWorkspaceAdd",
    "settings.advisorModeWorkspaceRequired",
    "settings.advisorModeWorkspaceDuplicate",
    "settings.advisorWorkspaceEmptyActing",
    "advisor.workspaceNotice.title",
    "advisor.workspaceNotice.missing",
    "advisor.workspaceNotice.invalid",
    "advisor.workspaceNotice.pathLabel",
    "advisor.workspaceNotice.pathPlaceholder",
    "advisor.workspaceNotice.add",
    "advisor.workspaceNotice.addRequired",
    "advisor.workspaceNotice.addDuplicate",
    "advisor.workspaceNotice.suggestion",
    "advisor.workspaceNotice.switchToRead",
)


def _catalog(language: str) -> dict[str, str]:
    return json.loads((UI_ROOT / "i18n" / f"{language}.json").read_text(encoding="utf-8"))


def test_every_string_of_the_flow_is_in_both_catalogs() -> None:
    """No English fallback in the Turkish UI: every key exists in both, with the same placeholders."""
    tr = _catalog("tr")
    en = _catalog("en")

    for key in WORKSPACE_KEYS:
        assert key in en, f"en.json is missing '{key}'"
        assert key in tr, f"tr.json is missing '{key}'"
        assert en[key].strip() and tr[key].strip(), f"'{key}' is empty"
        assert tr[key] != en[key], f"'{key}' is not translated"

    # The placeholders are the same in both, so a Turkish sentence never shows a raw `{mode}`.
    for key in WORKSPACE_KEYS:
        assert set(_placeholders(en[key])) == set(_placeholders(tr[key])), key

    # The two sentences that name the mode and the problems carry them.
    assert "{mode}" in en["advisor.workspaceNotice.missing"]
    assert "{mode}" in tr["advisor.workspaceNotice.missing"]
    assert "{folders}" in en["advisor.workspaceNotice.invalid"]
    assert "{folders}" in tr["advisor.workspaceNotice.invalid"]
    assert "{path}" in en["advisor.workspaceNotice.suggestion"]
    assert "{path}" in tr["advisor.workspaceNotice.suggestion"]


def _placeholders(text: str) -> list[str]:
    found: list[str] = []
    index = 0
    while True:
        start = text.find("{", index)
        if start < 0:
            return found
        end = text.find("}", start)
        if end < 0:
            return found
        found.append(text[start + 1 : end])
        index = end + 1


def test_the_settings_card_keeps_the_mode_and_the_workspace_together() -> None:
    """The mode card holds the folder field, the note and the blocked save (ADR 0019 §3.2)."""
    source = (UI_ROOT / "screens" / "settings.js").read_text(encoding="utf-8")
    card = source[source.index("function renderAdvisorPermissionModeCard(") :]
    card = card[: card.index("\n}\n") + 3]

    for required in (
        "onSaveWorkspace",
        "let workspace = [...permissionSettings.workspace];",
        "function needsWorkspace()",
        "isActingPermissionMode(selectedMode) && workspace.length === 0",
        "saveBtn.disabled = !changed || blocked;",
        "settings.advisorModeNeedsWorkspace",
        "settings.advisorModeWorkspaceAdd",
        "settings.advisorModeWorkspacePathLabel",
        "agm-advisor-mode-workspace",
        "agm-advisor-mode-workspace-note",
        "agm-advisor-mode-workspace-list",
        "agm-advisor-mode-workspace-add",
        "onSaveWorkspace(next, saveModeAfter ? { then: () => onSaveMode(selectedMode) } : {});",
    ):
        assert required in card, f"the mode card is missing '{required}'"

    # The folder is written first and the mode right after it, from the same card: one flow, one password prompt.
    assert "const saveModeAfter =" in card
    assert "then: () => onSaveMode(selectedMode)" in card
    assert "then: options && options.then ? options.then : null" in source
    assert "if (typeof then === \"function\") {" in source

    # The workspace card refuses to empty the list while an acting mode is set, before the confirmation opens.
    workspace_card = source[source.index("function renderAdvisorWorkspaceCard(") :]
    workspace_card = workspace_card[: workspace_card.index("\n}\n") + 3]
    assert "const blocked = folders.length === 0 && isActingPermissionMode(permissionSettings.mode);" in (
        workspace_card
    )
    assert "settings.advisorWorkspaceEmptyActing" in workspace_card


def test_the_panel_shows_a_localized_notice_with_the_two_fixes() -> None:
    """The panel never shows the server's English sentence for the workspace refusal (ADR 0019 §3.2)."""
    source = (UI_ROOT / "components" / "advisor-panel.js").read_text(encoding="utf-8")

    for required in (
        "advisorWorkspaceMissing",
        "function workspaceBlocked()",
        "function renderWorkspaceNotice()",
        "function addWorkspaceFolder()",
        "function switchToReadMode()",
        "function useSuggestedFolder()",
        "function loadWorkspaceSuggestion()",
        "advisor.workspaceNotice.title",
        "advisor.workspaceNotice.missing",
        "advisor.workspaceNotice.invalid",
        "advisor.workspaceNotice.add",
        "advisor.workspaceNotice.switchToRead",
        "advisor.workspaceNotice.suggestion",
        "agm-advisor-workspace-notice",
        "agm-advisor-workspace-notice-add",
        "agm-advisor-workspace-notice-actions",
        "DECISION_FAMILIES.CONFIG_SET",
        'openConfigSetDecision("advisor.workspace"',
        'openConfigSetDecision("advisor.permission_mode"',
        "buildConfigSetPayload(key, value)",
        "getProjects()",
    ):
        assert required in source, f"the panel is missing '{required}'"

    # The 409 is the panel's own notice, not the server's sentence: the workspace branch sets the notice and clears
    # the composer error, and only the mode refusal still shows the server's message.
    send_block = source[source.index("async function performSend(") :]
    send_block = send_block[: send_block.index("async function handleStopTurn(")]
    assert 'error.code === "workspace_required"' in send_block
    assert "workspaceNotice = {" in send_block
    assert 'reason: data.reason === "invalid" ? "invalid" : "missing"' in send_block
    assert "composerError = null;" in send_block
    assert 'error.code === "permission_mode_unsupported"' in send_block
    assert 'composerError = serverMessage(error) || t("advisor.sendFailed");' in send_block

    # The notice is rendered on every composer sync, so the state poll shows it before the owner types anything.
    status_block = source[source.index("function renderComposerStatus()") :]
    status_block = status_block[: status_block.index("function syncComposerState()")]
    assert "renderWorkspaceNotice();" in status_block
    # And the state poll clears it once the folders change.
    poll_block = source[source.index("async function pollState(") :]
    poll_block = poll_block[: poll_block.index("const liveRefresh = createLiveRefresh(")]
    assert "syncWorkspaceNotice();" in poll_block


def test_the_model_reads_the_folders_and_answers_whether_the_notice_is_due() -> None:
    """``advisorWorkspaceMissing`` is the one question the panel asks, and the state carries the folders."""
    source = (UI_ROOT / "models" / "advisor.js").read_text(encoding="utf-8")

    assert 'workspace: "workspace"' in source
    assert "export function advisorWorkspaceMissing(state)" in source
    assert "if (!isActingPermissionMode(obj.permissionMode)) {" in source
    assert "return folders.length === 0;" in source
    assert "workspace," in source


def test_the_model_maps_the_refused_folders_and_answers_whether_the_invalid_notice_is_due() -> None:
    """``workspace_refused`` is mapped, and ``advisorWorkspaceInvalid`` is the question the panel asks on open."""
    source = (UI_ROOT / "models" / "advisor.js").read_text(encoding="utf-8")

    # The wire key, the mapping and the empty answer of a state that carries none.
    assert 'workspaceRefused: "workspace_refused"' in source
    assert "const rawRefused = root[ADVISOR_STATE_KEYS.root.workspaceRefused];" in source
    assert "const workspaceRefused = Array.isArray(rawRefused)" in source
    assert "workspaceRefused," in source
    assert "workspaceRefused: []," in source

    # The helper: an acting mode with a refused folder, and nothing else.
    assert "export function advisorWorkspaceInvalid(state)" in source
    invalid_block = source[source.index("export function advisorWorkspaceInvalid(state)") :]
    invalid_block = invalid_block[: invalid_block.index("\n}\n")]
    assert "if (!isActingPermissionMode(obj.permissionMode)) {" in invalid_block
    assert "const refused = Array.isArray(obj.workspaceRefused) ? obj.workspaceRefused.filter(Boolean) : [];" in (
        invalid_block
    )
    assert "return refused.length > 0;" in invalid_block


def test_the_panel_shows_the_invalid_notice_on_open_and_clears_it() -> None:
    """The state, not a refused send, is what shows the "invalid folder" notice (ADR 0019 §3.2)."""
    source = (UI_ROOT / "components" / "advisor-panel.js").read_text(encoding="utf-8")

    assert "advisorWorkspaceInvalid," in source

    # The notice is rebuilt from the state: the same shape the 409 path sets, with the refused folders and the mode.
    sync_block = source[source.index("function syncWorkspaceNotice()") :]
    sync_block = sync_block[: sync_block.index("function renderWorkspaceNotice()")]
    assert "if (advisorWorkspaceInvalid(advisorState)) {" in sync_block
    assert 'reason: "invalid",' in sync_block
    assert "refused: advisorState.workspaceRefused.slice()," in sync_block
    assert "workspace: workspaceFolders()," in sync_block
    # ... and cleared when a later state says the folders are fine.
    assert "workspaceNotice = null;" in sync_block

    # On open, before the owner types anything: the first state read runs the same sync.
    initial_block = source[source.index("async function loadInitial()") :]
    initial_block = initial_block[: initial_block.index("async function pollState(")]
    assert "advisorState = mapAdvisorState(stateDoc);" in initial_block
    assert "syncWorkspaceNotice();" in initial_block

    # Every refresh too.
    poll_block = source[source.index("async function pollState(") :]
    poll_block = poll_block[: poll_block.index("const liveRefresh = createLiveRefresh(")]
    assert "syncWorkspaceNotice();" in poll_block

    # Sending is blocked the same way the missing case is: the button is disabled and the send returns.
    counter_block = source[source.index("function updateCharCounterAndSendState()") :]
    counter_block = counter_block[: counter_block.index("function renderComposerStatus()")]
    assert "const blocked = workspaceBlocked();" in counter_block
    assert "sendBtn.disabled = !canType || blocked || !raw.trim() || overLimit;" in counter_block
    send_block = source[source.index("async function handleSend()") :]
    send_block = send_block[: send_block.index("async function performSend(")]
    assert "if (workspaceBlocked()) {" in send_block

    # The 409 path is untouched: a refused send still sets the notice, and the missing case still says "missing".
    perform_block = source[source.index("async function performSend(") :]
    perform_block = perform_block[: perform_block.index("async function handleStopTurn(")]
    assert 'error.code === "workspace_required"' in perform_block
    assert 'reason: data.reason === "invalid" ? "invalid" : "missing",' in perform_block
    assert "composerError = null;" in perform_block


def test_the_styles_of_the_notice_and_the_card_exist() -> None:
    """The notice and the card's workspace block are styled, so neither renders as bare text."""
    css = (UI_ROOT / "styles" / "components.css").read_text(encoding="utf-8")

    for selector in (
        ".agm-advisor-mode-workspace {",
        ".agm-advisor-mode-workspace-note {",
        ".agm-advisor-mode-workspace-list {",
        ".agm-advisor-mode-workspace-item {",
        ".agm-advisor-mode-workspace-add {",
        ".agm-advisor-workspace-notice {",
        ".agm-advisor-workspace-notice-head {",
        ".agm-advisor-workspace-notice-body {",
        ".agm-advisor-workspace-notice-add {",
        ".agm-advisor-workspace-notice-actions {",
    ):
        assert selector in css, f"styles/components.css is missing '{selector}'"


def test_the_docs_say_what_the_owner_sees() -> None:
    """``docs/gui.md``'s advisor section says the mode and the workspace are decided together."""
    gui_doc = (Path(__file__).resolve().parents[1] / "docs" / "gui.md").read_text(encoding="utf-8")

    assert "workspace_required" in gui_doc
    assert "workspace_refused" in gui_doc
    assert "Switch to Read" in gui_doc
    assert "409" in gui_doc
