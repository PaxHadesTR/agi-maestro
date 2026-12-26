"""ADR 0019 gate: what the live gate found or could not observe, pinned where no other test names it directly.

- The five families the HTTP gate could not preview hermetically (a container runtime, a `gh` login, a rejected fix)
  sit in the registry group of the class ADR 0019 §2.6 gives them; the two command groups the first run found without
  a route (`discover-projects`, `model-dispatch`) have one now.
- Auto asks only for the locked actions of ADR 0020 §2, and its warning, in both languages, and the advisor's own
  mode section say so — including that a command's text is matched, not its effects. The mode ADR 0020 §1 removed
  (`auto_edits`) is gone from the catalog and from the modes the program offers.
- Every acting mode's section tells the advisor that it may act and in which folders, because without it the live
  advisor believed the panel was read-only (the first live run).
"""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from agi_maestro import advisor_permissions, gui_decisions
from agi_maestro.engine import api

UI = Path(__file__).resolve().parents[1] / "src" / "agi_maestro" / "ui"


@pytest.mark.parametrize(
    ("family", "group", "adr_class"),
    [
        ("tools.pull", "OFFMACHINE_FAMILIES", "offmachine"),
        ("context.set", "REPOSITORY_FAMILIES", "offmachine"),
        ("report.upload", "SEND_FAMILIES", "offmachine"),
        ("advisories.export", "SEND_FAMILIES", "offmachine"),
        ("remediations.replan", "MODEL_FAMILIES", "critical"),
        ("models.dispatch", "MODEL_FAMILIES", "critical"),
    ],
)
def test_the_families_the_live_gate_could_not_preview_are_in_their_class_group(
    family: str, group: str, adr_class: str
) -> None:
    # Every family of these groups previews as the group's class (tests/test_gui_offmachine_{a,b,c}.py and
    # tests/test_gui_model_ops.py hold that with fakes); here the family is pinned to the group the ADR's class needs.
    assert family in getattr(gui_decisions, group)
    assert family in gui_decisions.ALL_FAMILIES
    assert adr_class in gui_decisions.CLASSES


def test_discover_projects_has_its_gui_read() -> None:
    assert callable(getattr(api.EngineApi, "projects_discover", None))


@pytest.mark.parametrize("language", ["en", "tr"])
def test_the_auto_warning_names_the_locked_actions_and_the_text_match(language: str) -> None:
    """ADR 0020 §2: Auto asks only for the locked actions, and the rule matches a command's text, not its effects."""
    catalog = json.loads((UI / "i18n" / f"{language}.json").read_text(encoding="utf-8"))
    text = catalog["advisor.modeWarning.auto"]

    assert "git" in text, language
    assert "permission" in text.lower() or "yetki" in text.lower(), language
    # The limit is said plainly, in both languages.
    assert ("text" in text and "effects" in text) or ("metnini" in text and "etkisini" in text), language


@pytest.mark.parametrize("language", ["en", "tr"])
def test_the_removed_auto_edits_mode_is_gone_from_the_catalog(language: str) -> None:
    """ADR 0020 §1: `auto_edits` is removed, so neither its label nor its warning is a catalog key any more."""
    catalog = json.loads((UI / "i18n" / f"{language}.json").read_text(encoding="utf-8"))

    assert "advisor.mode.autoEdits" not in catalog
    assert "advisor.modeWarning.autoEdits" not in catalog
    assert "auto_edits" not in advisor_permissions.MODES
    assert advisor_permissions.normalize_mode("auto_edits") == advisor_permissions.MODE_AUTO


def test_the_auto_section_names_the_locked_actions_and_the_text_match() -> None:
    section = advisor_permissions.mode_instructions(advisor_permissions.MODE_AUTO, ("C:/work/repo",))

    assert "locked actions" in section
    assert "matches a command's text, not its effects" in section
    assert "git history that cannot be recovered" in section


@pytest.mark.parametrize("mode", advisor_permissions.ACTING_MODES)
def test_every_acting_mode_tells_the_advisor_it_may_act_and_where(mode: str) -> None:
    section = advisor_permissions.mode_instructions(mode, ("C:/work/repo",))

    assert "## This turn's permission mode" in section
    assert "`C:/work/repo`" in section
    assert "Never claim that something ran or changed unless a tool result shows it." in section
