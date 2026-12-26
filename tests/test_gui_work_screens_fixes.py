"""The work screens' confirmed defects of the release audit (docs/gui-design.md, ADR 0018).

Every test is static, or runs the pure module logic under Node.js: no browser, no Engine, no agent CLI and no network,
exactly like `tests/test_gui_frontend.py`. The run document's own count is built on a `tmp_path` database through the
same builder the API answers with.
"""

from __future__ import annotations

import json
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro.db import connect, initialize  # noqa: E402
from gui_dom import run_dom  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
UI_ROOT = REPO_ROOT / "src" / "agi_maestro" / "ui"

# The codes the repair loop records (`repair.py`), the recheck results (`benchmarks/recheck.py`,
# `runtime_context/ui_recheck.py`) and the review's verdicts: each one is shown in the owner's language.
KNOWN_REPAIR_OUTCOMES: tuple[str, ...] = (
    "VERIFIED",
    "ESTABLISHED",
    "DISPATCH_FAILED",
    "VIOLATION",
    "REGRESSION",
    "NOT_RED",
    "REPRO_STILL_RED",
    "REPRO_CHANGED",
    "REVIEW_REJECTED",
    "REVIEW_UNAVAILABLE",
    "TOOL_STILL_FINDS",
    "TOOL_NEW_HIT",
    "TOOL_UNVERIFIED",
    "BENCH_STILL_SLOW",
    "BENCH_UNVERIFIED",
    "UI_STILL_FAILS",
    "UI_NEW_HIT",
    "UI_UNVERIFIED",
)
KNOWN_RECHECK_STATUSES: tuple[str, ...] = (
    "passed",
    "TOOL_STILL_FINDS",
    "TOOL_NEW_HIT",
    "TOOL_UNVERIFIED",
    "BENCH_STILL_SLOW",
    "BENCH_UNVERIFIED",
    "UI_STILL_FAILS",
    "UI_NEW_HIT",
    "UI_UNVERIFIED",
)
KNOWN_REVIEW_VERDICTS: tuple[str, ...] = ("approve", "changes", "reject", "unavailable")


def _run_node_module(script: str) -> str:
    """Execute a small ES module snippet with Node.js (skipped only when node is absent)."""
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    completed = subprocess.run(
        [node, "--input-type=module", "-e", script],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        encoding="utf-8",
        check=False,
        timeout=60,
    )
    assert completed.returncode == 0, (
        f"node exited with {completed.returncode}:\nSTDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}"
    )
    return completed.stdout.strip()


def _module_url(relative: str) -> str:
    """A UI module's import specifier, as a JS string literal."""
    return json.dumps((UI_ROOT / relative).as_uri())


def _node_value(value: Any) -> str:
    """A Python value as a JS literal."""
    return json.dumps(value)


def _run_node_script(template: str, replacements: dict[str, str]) -> str:
    """Run a node snippet whose `__NAME__` placeholders are the given JS literals."""
    script = template
    for name, text in replacements.items():
        placeholder = f"__{name}__"
        assert placeholder in script, f"Unknown placeholder {placeholder}"
        script = script.replace(placeholder, text)
    return _run_node_module(script)


def _read_catalog(lang: str) -> dict[str, str]:
    return json.loads((UI_ROOT / "i18n" / f"{lang}.json").read_text(encoding="utf-8"))


def _read(relative: str) -> str:
    return (UI_ROOT / relative).read_text(encoding="utf-8")


def _function_body(source: str, signature: str) -> str:
    """One function's body: from its `signature` to the closing brace at the same indentation."""
    start = source.index(signature)
    line_start = source.rfind("\n", 0, start) + 1
    indent = source[line_start:start]
    end = source.index(f"\n{indent}}}\n", start + len(signature))
    return source[start:end]


def test_the_findings_status_filter_knows_deferred_and_skipped() -> None:
    """A DEFER or SKIP decision, and a DEFERRED or SKIPPED lifecycle, are their own filter options."""
    out = _run_node_script(
        """
        import { findingStatusKey } from __FINDINGS__;
        const key = (finding) => findingStatusKey({ verificationStatus: "VERIFIED", ...finding });
        console.log(JSON.stringify({
          deferredDecision: key({ activeDecision: "DEFER" }),
          deferredLifecycle: key({ lifecycle: "DEFERRED" }),
          skippedDecision: key({ activeDecision: "SKIP" }),
          skippedLifecycle: key({ lifecycle: "SKIPPED" }),
          dismissBeatsSkip: key({ activeDecision: "DISMISS", lifecycle: "SKIPPED" }),
          applyBeatsDefer: key({ activeDecision: "APPLY", lifecycle: "DEFERRED" }),
          plainVerified: key({}),
        }));
        """,
        {"FINDINGS": _module_url("models/findings.js")},
    )
    assert json.loads(out) == {
        "deferredDecision": "DEFERRED",
        "deferredLifecycle": "DEFERRED",
        "skippedDecision": "SKIPPED",
        "skippedLifecycle": "SKIPPED",
        "dismissBeatsSkip": "DISMISSED",
        "applyBeatsDefer": "APPLY",
        "plainVerified": "VERIFIED",
    }

    screen_src = _read("screens/findings.js")
    label_body = _function_body(screen_src, "function statusOptionLabel(statusKey)")
    for status_key, catalog_key in (("DEFERRED", "deferred"), ("SKIPPED", "skipped")):
        assert re.search(
            rf'case "{status_key}":\s*\n\s*return t\("findingStatus\.{catalog_key}"\);',
            label_body,
        ), f"statusOptionLabel must offer {status_key} with findingStatus.{catalog_key}"

    en = _read_catalog("en")
    tr = _read_catalog("tr")
    for catalog_key in ("findingStatus.deferred", "findingStatus.skipped"):
        assert en[catalog_key].strip() and tr[catalog_key].strip()


def test_the_finding_page_disables_the_decisions_the_server_would_refuse() -> None:
    """An E4 advisory cannot be applied, and a candidate finding cannot be decided at all."""
    out = _run_node_script(
        """
        import { findingDecisionGate } from __SCREEN__;
        const base = {
          findingId: "F-1",
          runId: "RUN-1",
          evidenceClass: "E2",
          verificationStatus: "VERIFIED",
          executionEligible: true,
        };
        const gate = (overrides) => findingDecisionGate({ ...base, ...overrides });
        console.log(JSON.stringify({
          advisory: gate({ evidenceClass: "E4" }),
          candidate: gate({ verificationStatus: "CANDIDATE" }),
          unverified: gate({ verificationStatus: "LEGACY_UNVERIFIED" }),
          partiallyVerified: gate({ verificationStatus: "PARTIALLY_VERIFIED" }),
          notEligible: gate({ executionEligible: false }),
          ready: gate({}),
          noRun: findingDecisionGate({ findingId: "F-1" }),
        }));
        """,
        {"SCREEN": _module_url("screens/finding-detail.js")},
    )
    data = json.loads(out)
    assert data["advisory"] == {
        "canDecide": True,
        "applyDisabled": True,
        "reasonKey": "decisions.advisoryReason",
    }
    assert data["candidate"]["canDecide"] is False
    assert data["candidate"]["applyDisabled"] is True
    assert data["candidate"]["reasonKey"] == "decisions.candidateReason"
    for key in ("unverified", "partiallyVerified"):
        assert data[key]["canDecide"] is True
        assert data[key]["applyDisabled"] is True
        assert data[key]["reasonKey"] == "decisions.unverifiedReason"
    assert data["notEligible"]["applyDisabled"] is True
    assert data["notEligible"]["reasonKey"] == "decisions.notEligibleReason"
    assert data["ready"] == {"canDecide": True, "applyDisabled": False, "reasonKey": None}
    assert data["noRun"] == {
        "canDecide": False,
        "applyDisabled": True,
        "reasonKey": "decisions.noRunIdReason",
    }

    en = _read_catalog("en")
    tr = _read_catalog("tr")
    for reason in (
        "decisions.advisoryReason",
        "decisions.candidateReason",
        "decisions.unverifiedReason",
        "decisions.notEligibleReason",
    ):
        assert en[reason].strip() and tr[reason].strip(), f"Missing short reason {reason} in a catalog"

    # The page follows the gate: Apply takes its own answer, the other three follow canDecide, and the reason is shown.
    screen_src = _read("screens/finding-detail.js")
    assert "const gate = findingDecisionGate(finding);" in screen_src
    assert "disabled: gate.applyDisabled," in screen_src
    assert screen_src.count("disabled: !canDecide,") == 3
    assert "reason.textContent = t(gate.reasonKey);" in screen_src


def test_the_run_document_counts_every_active_apply_finding(tmp_path: Path) -> None:
    """The header's Authorize button counts the whole run, not the first page of its findings."""
    from agi_maestro.engine import api

    db_path = tmp_path / "database" / "auditor.db"
    initialize(db_path)
    with connect(db_path) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES('alpha', 'Alpha', ?, 'proj-alpha')",
            (str(tmp_path / "repo"),),
        )
        conn.execute(
            "INSERT INTO audit_runs(run_id, project_key, status) VALUES('RUN-1', 'alpha', 'READY_FOR_REVIEW')"
        )
        for number in range(1, 56):
            conn.execute(
                """INSERT INTO findings(finding_id, project_key, run_id, fingerprint, title, category, check_id,
                       severity, confidence, evidence, impact, recommendation, lifecycle, verification_status,
                       execution_eligible)
                   VALUES(?, 'alpha', 'RUN-1', ?, ?, 'bugs', 'CHK-1', 'LOW', 'LIKELY', 'e', 'i', 'r', 'OPEN',
                          'VERIFIED', 1)""",
                (f"F-{number:03d}", f"fp-{number:03d}", f"Finding {number}"),
            )
        # Row 55 is the run's only active APPLY decision: the first page (50 rows) holds none of it.
        conn.execute("INSERT INTO decisions(finding_id, run_id, decision) VALUES('F-055', 'RUN-1', 'APPLY')")
        conn.commit()

    engine = api.EngineApi(home=tmp_path, db_path=db_path)
    document = engine.run_document("RUN-1")
    assert document["active_apply_count"] == 1

    with connect(db_path) as conn:
        # A DEFER is not an authorization, and a superseded APPLY is the run's history, not its count.
        conn.execute("INSERT INTO decisions(finding_id, run_id, decision) VALUES('F-001', 'RUN-1', 'DEFER')")
        conn.execute("UPDATE decisions SET superseded=1 WHERE finding_id='F-055'")
        conn.commit()
    assert engine.run_document("RUN-1")["active_apply_count"] == 0

    # The page fills the gap from the server's count: the loaded rows can only add to it.
    out = _run_node_script(
        """
        import { countActiveApplyFindings, countRunApplyFindings, mapRunDocument } from __RUN_MODEL__;
        const rows = Array.from({ length: 50 }, (unused, index) => ({
          findingId: "F-" + String(index + 1).padStart(3, "0"),
          lifecycle: "OPEN",
        }));
        const mapped = mapRunDocument({ run_id: "RUN-1", active_apply_count: 1 });
        console.log(JSON.stringify({
          mappedCount: mapped.activeApplyCount,
          pageOnly: countRunApplyFindings({ activeApplyCount: 1 }, rows),
          loadedOnly: countRunApplyFindings(
            { activeApplyCount: 0 },
            [...rows, { activeDecision: "APPLY" }, { activeDecision: "APPLY" }]
          ),
          missingField: countRunApplyFindings({}, [{ activeDecision: "APPLY" }]),
          plainCount: countActiveApplyFindings(rows),
          unknownDocument: mapRunDocument({ run_id: "RUN-1" }).activeApplyCount,
        }));
        """,
        {"RUN_MODEL": _module_url("models/run.js")},
    )
    mapped = json.loads(out)
    assert mapped == {
        "mappedCount": 1,
        "pageOnly": 1,
        "loadedOnly": 2,
        "missingField": 1,
        "plainCount": 0,
        "unknownDocument": 0,
    }

    run_src = _read("screens/run-detail.js")
    header_body = _function_body(run_src, "function syncHeaderActions()")
    assert "const applyCount = state ? countRunApplyFindings(state.run, state.findings) : 0;" in header_body


def test_saving_pins_rebuilds_the_edit_table_from_the_server() -> None:
    """The reload after Save as pins must rebuild the edit table, so the stale one is dropped before it."""
    models_src = _read("screens/models.js")

    decision_body = _function_body(
        models_src, "function openRoutingDecision(dialogOptions, resultTitle = null, beforeReload = null)"
    )
    assert "beforeReload();" in decision_body
    assert decision_body.index("beforeReload();") < decision_body.index("load({ userTriggered: false });")

    for signature in ("function openSaveAsPinsDialog(pins)", "function openApplyOnceDialog(changed)"):
        body = _function_body(models_src, signature)
        assert "editDirty = false;" in body, f"{signature} must let the reload rebuild the edit table"
        assert body.index("editDirty = false;") > body.index("openRoutingDecision(")


def test_the_job_kind_filter_lists_every_registered_kind() -> None:
    """The kind filter offers every kind the Engine registers, not only the ones the fetched rows happen to hold."""
    import agi_maestro.engine  # noqa: F401 - importing the package is what registers its kinds
    from agi_maestro.engine import kinds

    jobs_src = _read("screens/jobs.js")
    match = re.search(r"const KNOWN_KINDS = \[(.*?)\];", jobs_src, re.DOTALL)
    assert match is not None, "screens/jobs.js must declare KNOWN_KINDS as an array"
    known = re.findall(r'"([a-z_]+)"', match.group(1))

    registered = set(kinds.kinds())
    assert len(known) == len(set(known)), "KNOWN_KINDS must not repeat a kind"
    # `selftest` is the internal kind the Engine does not offer in normal help: it is not a filter option.
    assert "selftest" not in known
    missing = sorted(registered - {"selftest"} - set(known))
    extra = sorted(set(known) - registered)
    assert set(known) == registered - {"selftest"}, f"KNOWN_KINDS is missing {missing} and carries {extra}"

    # Every kind has a name in words, in both languages: `embeddings_reembed` says nothing to the owner.
    model = (UI_ROOT / "models" / "jobs.js").read_text(encoding="utf-8")
    named = dict(re.findall(r"^  ([a-z_]+): \"(jobs\.kind\.[A-Za-z]+)\",$", model, re.MULTILINE))
    assert set(named) == registered
    for language in ("en", "tr"):
        catalog = json.loads((UI_ROOT / "i18n" / f"{language}.json").read_text(encoding="utf-8"))
        assert all(catalog.get(key) for key in named.values()), language


def test_the_finding_page_localizes_the_repair_outcomes_rechecks_and_verdicts() -> None:
    """Every known code reads as a sentence in the owner's language; an unknown one stays as the server wrote it."""
    out = _run_node_script(
        """
        import { recheckStatusLabel, repairOutcomeLabel, repairVerdictLabel } from __SCREEN__;
        const outcomes = Object.fromEntries(
          __OUTCOMES__.map((code) => [code, repairOutcomeLabel(code)])
        );
        const rechecks = Object.fromEntries(
          __RECHECKS__.map((code) => [code, recheckStatusLabel(code)])
        );
        const verdicts = Object.fromEntries(
          __VERDICTS__.map((code) => [code, repairVerdictLabel(code)])
        );
        console.log(JSON.stringify({
          outcomes,
          rechecks,
          verdicts,
          unknownOutcome: repairOutcomeLabel("TESTS_FAILED"),
          unknownRecheck: recheckStatusLabel("future_status"),
          unknownVerdict: repairVerdictLabel("later_verdict"),
          emptyVerdict: repairVerdictLabel(""),
        }));
        """,
        {
            "SCREEN": _module_url("screens/finding-detail.js"),
            "OUTCOMES": _node_value(list(KNOWN_REPAIR_OUTCOMES)),
            "RECHECKS": _node_value(list(KNOWN_RECHECK_STATUSES)),
            "VERDICTS": _node_value(list(KNOWN_REVIEW_VERDICTS)),
        },
    )
    data = json.loads(out)
    en = _read_catalog("en")
    tr = _read_catalog("tr")

    for group in ("outcomes", "rechecks", "verdicts"):
        codes: dict[str, str] = data[group]
        assert codes, f"{group} resolved nothing"
        for code, key in codes.items():
            assert key, f"{group}: {code} resolves to no catalog key"
            assert key != code, f"{group}: {code} still renders as its raw code"
            assert en.get(key, "").strip(), f"{group}: {code} -> missing en key {key}"
            assert tr.get(key, "").strip(), f"{group}: {code} -> missing tr key {key}"

    # An unknown code is the server's own text, never a wrong sentence.
    assert data["unknownOutcome"] == ""
    assert data["unknownRecheck"] == ""
    assert data["unknownVerdict"] == ""
    assert data["emptyVerdict"] == ""

    screen_src = _read("screens/finding-detail.js")
    assert "repairOutcomeLabel(outcome) || norm" in screen_src
    assert "recheckStatusLabel(status) || status" in screen_src
    assert "repairVerdictLabel(repair.review.verdict) || repair.review.verdict" in screen_src


def test_a_queue_row_without_a_project_says_global() -> None:
    """A job with no project reads `Global`, as the schedules table and the job page already say."""
    jobs_src = _read("screens/jobs.js")
    cells = re.findall(r'key: "projectKey",(.*?)\n      \},', jobs_src, re.DOTALL)
    assert len(cells) == 2, "the queue and the schedules tables both render a project cell"
    for cell in cells:
        assert 't("jobs.scheduleGlobal")' in cell
        assert 't("common.none")' not in cell

    en = _read_catalog("en")
    tr = _read_catalog("tr")
    assert en["jobs.scheduleGlobal"].strip() and tr["jobs.scheduleGlobal"].strip()


def test_the_edit_table_section_shows_its_description_once() -> None:
    """The edit mode's sentence was appended at the section top and again inside the actions card."""
    models_src = _read("screens/models.js")
    section_body = _function_body(models_src, "function renderEditTableSection(state, handlers)")
    assert section_body.count('t("models.editDesc")') == 1
    assert "desc.cloneNode(" not in models_src


# --- the Settings screen ----------------------------------------------------------------------------------------------

_SETTINGS_ROUTES = """(url) => {
  if (url.startsWith("/api/v1/settings")) return { body: { groups: [], settings: [] } };
  if (url === "/ui/api/ops/preview") {
    return { body: { preview_token: "p1", family: "config.set", items: [], critical: false } };
  }
  if (url === "/ui/api/ops/commit") return { body: { result: {} } };
  if (url === "/ui/api/folders/pick") return new Promise((resolve) => { globalThis.answerPick = resolve; });
  return undefined;
}"""

_MOUNT_SETTINGS = """
const { renderSettings } = await load("screens/settings.js");
const headers = [];
const screen = renderSettings({ setHeaderActions: (nodes) => headers.push(...nodes), eventBus: null });
document.body.append(screen.element, ...headers);
await settle(100);
const byId = (id) => document.getElementById(id);
const background = async () => { await screen.refresh(); await settle(); };
"""


def test_a_background_read_does_not_rebuild_a_settings_form_the_owner_is_working_in() -> None:
    """Typed text, a focused field and a commit: only the first two keep the form through a background read."""
    data = run_dom(
        _MOUNT_SETTINGS
        + """
const id = "agm-settings-advisor-workspace-path";
const typed = byId(id);
typed.value = "C:/typed";
typed.dispatchEvent({ type: "input" });
await background();
const keptTyped = byId(id) === typed && typed.value === "C:/typed";

headers.find((el) => el.textContent === t("common.refresh")).click();
await settle();
const manualRedraws = byId(id) !== typed;

const focused = byId(id);
focused.focus();
await background();
const keptFocused = byId(id) === focused;
focused.blur();
await background();
const redrawnWhenLeft = byId(id) !== focused;

// A committed decision redraws the form, whatever was typed or focused.
const before = byId("agm-settings-advisor-mode-workspace-path");
before.value = "C:/new";
before.dispatchEvent({ type: "input" });
byText(t("settings.advisorModeWorkspaceAdd")).click();
await settle();
// The dialog's last button commits.
document.querySelector(".agm-dialog").querySelectorAll("button").at(-1).click();
await settle(100);
emit({ keptTyped, manualRedraws, keptFocused, redrawnWhenLeft,
  committed: requests.some((r) => r.url === "/ui/api/ops/commit"),
  redrawnAfterCommit: byId("agm-settings-advisor-mode-workspace-path") !== before });
""",
        routes=_SETTINGS_ROUTES,
    )
    assert data == {
        "keptTyped": True,
        "manualRedraws": True,
        "keptFocused": True,
        "redrawnWhenLeft": True,
        "committed": True,
        "redrawnAfterCommit": True,
    }


def test_a_cancelled_folder_decision_leaves_the_list_as_it_was() -> None:
    data = run_dom(
        _MOUNT_SETTINGS
        + """
const input = byId("agm-settings-advisor-mode-workspace-path");
input.value = "C:/new";
byText(t("settings.advisorModeWorkspaceAdd")).click();
await settle();
byText(t("common.cancel"), "button", document.querySelector(".agm-dialog")).click();
await settle();
emit({ listed: document.querySelectorAll(".agm-advisor-mode-workspace-item").length, typed: input.value,
  asked: requests.filter((r) => r.url === "/ui/api/ops/preview").map((r) => r.body.payload) });
""",
        routes=_SETTINGS_ROUTES,
    )
    assert data == {
        "listed": 0,
        "typed": "C:/new",
        "asked": [{"key": "advisor.workspace", "value": ["C:/new"]}],
    }


def test_a_background_read_does_not_drop_the_answer_of_an_open_folder_window() -> None:
    data = run_dom(
        _MOUNT_SETTINGS
        + """
const input = byId("agm-settings-advisor-workspace-path");
byText(t("projects.browseButton"), "button", document.querySelector(".agm-advisor-workspace-form")).click();
await settle();
await background();
const kept = byId("agm-settings-advisor-workspace-path") === input;
globalThis.answerPick({ body: { status: "PICKED", path: "C:/picked" } });
await settle();
await background();
emit({ kept, added: document.querySelectorAll(".agm-advisor-workspace-path").map((el) => el.textContent) });
""",
        routes=_SETTINGS_ROUTES,
    )
    assert data == {"kept": True, "added": ["C:/picked"]}


def test_a_table_setting_shows_words_and_units_but_saves_the_raw_values() -> None:
    """Choice options, column headers and seconds are written for a reader; the option's value stays what is saved."""
    data = run_dom(
        """
const { renderSettings, renderSettingInlineEditor } = await load("screens/settings.js");
const editor = renderSettingInlineEditor(
  { key: "policy.free_plan", type: "choice", choices: ["reserve", "exclude", "allow"], value: "reserve",
    defaultValue: "reserve", source: "default" },
  {}
);
const options = editor.querySelectorAll("option").map((o) => [o.value, o.textContent]);

const screen = renderSettings({ setHeaderActions: () => {}, eventBus: null });
document.body.append(screen.element);
await settle(100);
const rows = screen.element.querySelectorAll("td").map((td) => td.textContent);
const headers = screen.element.querySelectorAll("th").map((th) => th.textContent);
emit({ options, rows, headers });
""",
        routes="""(url) => url.startsWith("/api/v1/settings") ? { body: { groups: [
          { table: "limits", kind: "keys", settings: [
            { key: "limits.audit_pass_seconds", type: "integer", value: 1800, default: 900, source: "config" }] },
          { table: "benchmarks", kind: "list", items: [{ name: "b", direction: "lower", timeout: 600 }],
            item_schema: [{ name: "direction", type: "choice", choices: ["lower", "higher"] },
                          { name: "timeout", type: "integer" }] }] } } : undefined""",
    )
    assert data["options"] == [
        ["reserve", "Keep as a reserve"],
        ["exclude", "Do not use"],
        ["allow", "Use normally"],
    ]
    assert any(cell.startswith("30 min") for cell in data["rows"]), data["rows"]
    assert "15 min" in data["rows"] and "10 min" in data["rows"]
    assert "Better direction" in data["headers"] and "Time limit" in data["headers"]

    en = _read_catalog("en")
    tr = _read_catalog("tr")
    from agi_maestro import gui_settings

    for group in gui_settings.SETTINGS_GROUPS:
        for spec in (*(group.entry_schema or ()), *(group.item_schema or ())):
            key = f"settings.fieldLabel.{group.table}.{spec.name}"
            assert en.get(key, "").strip() and tr.get(key, "").strip(), key


# --- the Usage screen -------------------------------------------------------------------------------------------------

def test_the_quota_meter_says_its_states_in_words() -> None:
    data = run_dom(
        """
const { renderQuotaMeter } = await load("screens/usage.js");
const { mapUsageDocument } = await load("models/usage.js");
const windows = mapUsageDocument({ quota: { windows: [
  { pool: "claude", percent_left: 10, reserve: { percent: 20, state: "active" } },
  { pool: "claude", percent_left: 60, reserve: { percent: 20, state: "enforced" } },
  { pool: "claude", percent_left: null, expired: true, reserve: { percent: 20, state: "off" } }] } }).quota.windows;
emit(windows.map((w) => renderQuotaMeter(w).textContent));
""",
        locale="tr",
    )
    tr = _read_catalog("tr")
    reached, not_reached, expired = data
    for text in data:
        assert not re.search(r"active|enforced|\(off\)", text), text
    assert tr["usage.reserveState.active"] in reached
    assert tr["usage.reserveState.enforced"] in not_reached
    assert tr["usage.resetBadge"] in expired and tr["health.unknown"] not in expired


def test_the_usage_breakdown_names_pools_and_kinds() -> None:
    data = run_dom(
        """
const { renderUsage } = await load("screens/usage.js");
const screen = renderUsage({ setHeaderActions: () => {}, eventBus: null });
document.body.append(screen.element);
await settle();
const seen = {};
for (const [group, label] of [["pool", "usage.byPool"], ["kind", "usage.byKind"]]) {
  byText(t(label)).click();
  await settle();
  seen[group] = screen.element.textContent;
}
emit(seen);
""",
        routes="""(url) => {
          const by = new URL(url, "http://x").searchParams.get("by");
          const key = by === "pool" ? "agy:claude_gpt" : by === "kind" ? "model_measure" : "a";
          return { body: { group_by: by, groups: [{ key, requests: 3 }] } };
        }""",
    )
    assert "Claude and GPT models" in data["pool"] and "agy:claude_gpt" not in data["pool"]
    assert "Model measurement" in data["kind"] and "model_measure" not in data["kind"]


# --- the Engine screen ------------------------------------------------------------------------------------------------

def test_an_operation_result_reads_in_words() -> None:
    data = run_dom(
        """
const { formatResultFields } = await load("models/engine.js");
const helpers = { translate: t, hasTranslation: i18n.hasTranslation, formatNumber: i18n.formatNumber };
emit(formatResultFields({ dry_run: true, ok: false, jobs: [1, 2], future_field: "x", nested: {} }, helpers));
"""
    )
    assert data == "Preview only: Yes · Passed: No · Jobs: 2 · future field: x"
    engine_src = _read("screens/engine.js")
    for function in ("function summarizeOperationResult(response)", "function formatMaintenanceCounts(counts)"):
        assert "formatResultFields(" in _function_body(engine_src, function)


# --- the Projects screens ---------------------------------------------------------------------------------------------

_DISABLED_PROJECT_ROUTES = """(url) => {
  if (url.startsWith("/api/v1/projects/a/settings")) {
    return { body: { project_key: "a", settings: { approval_mode: "manual", delivery_mode: "none",
      fix_mode: "ask", test_isolation: "auto", audit_profile: null } } };
  }
  if (url === "/api/v1/projects") {
    return { body: { projects: [{ project_key: "a", display_name: "A", enabled: 0, repo_path: "C:/a",
      schedule_cron: "0 4 * * 1" }] } };
  }
  if (url.startsWith("/api/v1/schedules")) {
    return { body: { schedules: [{ schedule_id: "audit:a", kind: "audit", project_key: "a", cron: "0 4 * * 1",
      enabled: true }] } };
  }
  return { body: {} };
}"""


def test_a_disabled_project_offers_enable_and_shows_its_schedule_as_off() -> None:
    data = run_dom(
        """
const { renderProjectDetail } = await load("screens/project-detail.js");
let actions = [];
const screen = renderProjectDetail({ projectKey: "a", setHeaderActions: (n) => { actions = n; }, eventBus: null });
document.body.append(screen.element);
await settle(100);
const summary = screen.element.querySelector(".agm-summary-schedule-row").textContent;
const buttons = () => screen.element.querySelectorAll("button").map((b) => b.textContent);
byText(t("projectDetail.tabSchedules") + "1").click();
await settle();
const schedules = { text: screen.element.querySelector("table").textContent, buttons: buttons() };
byText(t("projectDetail.tabSettings")).click();
await settle();
const card = screen.element.querySelector(".agm-auto-audit-card");
const help = screen.element.querySelectorAll(".agm-field-help").map((e) => e.textContent);

const { renderProjects } = await load("screens/projects.js");
let listActions = [];
const list = renderProjects({ setHeaderActions: (n) => { listActions = n; }, eventBus: null });
document.body.append(list.element);
await settle(100);
emit({ header: actions.map((n) => n.textContent), summary, schedules, help,
  card: card.textContent, cardButtons: card.querySelectorAll("button").map((b) => b.textContent),
  listButtons: list.element.querySelectorAll("button").map((b) => b.textContent) });
""",
        routes=_DISABLED_PROJECT_ROUTES,
    )
    en = _read_catalog("en")
    assert en["projectDetail.enableProject"] in data["header"]
    assert en["ops.startAudit"] not in data["header"] and en["ops.startAudit"] not in data["listButtons"]
    assert en["projectDetail.disableProject"] not in data["header"]
    # js-projects and gui-5: nothing says the disabled project is audited, and nothing offers to run it.
    assert data["summary"].startswith(en["schedule.descOff"])
    assert "Every Monday" not in data["schedules"]["text"] and en["schedule.descOff"] in data["schedules"]["text"]
    assert en["ops.runScheduleNow"] not in data["schedules"]["buttons"]
    assert en["schedule.descOff"] in data["card"] and en["status.disabled"] in data["card"]
    assert en["ops.runScheduleNow"] not in data["cardButtons"]
    assert en["projectDetail.autoAuditTurnOff"] not in data["cardButtons"]
    # js-projects-4: the five choices say what they do.
    for key in ("ApprovalMode", "DeliveryMode", "FixMode", "TestIsolation", "AuditProfile"):
        assert en[f"projectDetail.setting{key}Help"] in data["help"], key
        assert _read_catalog("tr")[f"projectDetail.setting{key}Help"].strip(), key


@pytest.mark.parametrize("opener", ["openContextSetDialog", "openRuntimeAddDialog"])
def test_a_refused_runtime_preview_keeps_what_was_typed(opener: str) -> None:
    data = run_dom(
        """
const dialogs = await load("screens/project-runtime.js");
dialogs.__OPENER__({ projectKey: "a" });
await settle();
const form = document.querySelector(".agm-dialog-scrim");
const inputs = form.querySelectorAll("input").filter((e) => e.type === "text");
inputs.forEach((input, index) => { input.value = "typed-" + index; });
const typed = inputs.map((input) => input.value);
form.querySelector(".agm-dialog-actions").querySelectorAll("button").at(-1).click();
await settle();
const asked = requests.some((r) => r.url.endsWith("/preview"));
const top = document.querySelectorAll(".agm-dialog-scrim").at(-1);
top.querySelector(".agm-dialog-actions").querySelectorAll("button").at(-1).click();
await settle();
emit({ asked, open: form.isConnected, shown: !form.classList.contains("agm-hidden"),
  kept: inputs.every((input, index) => input.value === typed[index]) });
""".replace("__OPENER__", opener),
        routes="""(url) => url.endsWith("/preview")
          ? { status: 400, body: { error: "invalid", detail: "refused" } } : undefined""",
    )
    assert data == {"asked": True, "open": True, "shown": True, "kept": True}


def test_the_runtime_exposure_note_names_the_tab_and_card_as_they_are_labelled() -> None:
    for language in ("en", "tr"):
        catalog = _read_catalog(language)
        note = catalog["projectDetail.settingRuntimeExposureNote"]
        assert f'"{catalog["projectDetail.tabContext"]}"' in note, language
        assert f'"{catalog["projectDetail.runtimeCardHeading"]}"' in note, language


def test_the_findings_badge_is_counted_by_the_shell_itself() -> None:
    """Opening the GUI on Overview shows the badge: no Findings or Projects screen has to be visited first."""
    data = run_dom(
        """
const { renderShell } = await load("screens/shell.js");
const shell = renderShell({});
document.body.append(shell.element);
await settle(150);
const link = shell.element.querySelectorAll("a").find((a) => a.href === "/ui/findings");
const badge = link.querySelector(".agm-nav-count");
emit({ text: badge.textContent, hidden: badge.classList.contains("agm-hidden") });
""",
        routes="""(url) => {
          if (url === "/api/v1/projects") {
            return { body: { projects: [{ project_key: "a", enabled: 1, latest_run_id: "RUN-1" }] } };
          }
          if (url.startsWith("/api/v1/findings")) {
            return { body: { findings: [
              { finding_id: "F1", lifecycle: "OPEN", verification_status: "VERIFIED" },
              { finding_id: "F2", lifecycle: "OPEN", verification_status: "REJECTED" }] } };
          }
          if (url === "/api/v1/status") {
            return { body: { engine: { running: true }, projects: [{ project_key: "a", latest_run_id: "RUN-1" }] } };
          }
          return undefined;
        }""",
    )
    assert data == {"text": "1", "hidden": False}

    shell_src = _read("screens/shell.js")
    job_handler = shell_src[shell_src.index('frame.event !== "job"') :]
    assert "refreshFindingsCount();" in job_handler[: job_handler.index("});")]
    # A decision on a run or a finding page asks for the count again.
    assert shell_src.count("onDecisionsChanged: refreshFindingsCount,") == 2
    for screen in ("screens/run-detail.js", "screens/finding-detail.js"):
        assert "context.onDecisionsChanged()" in _read(screen), screen


# --- what a background read leaves alone ------------------------------------------------------------------------------

_FIXTURES = Path(__file__).resolve().parent / "fixtures" / "gui"


def _fixture(name: str) -> dict[str, Any]:
    return json.loads((_FIXTURES / f"{name}.json").read_text(encoding="utf-8"))


def _fixture_routes(first: str) -> str:
    """Every read answered from the GUI fixtures; the first read of `first` waits for `globalThis.answer()`."""
    documents = {
        "/api/v1/projects/alpha/settings": _fixture("project-settings"),
        "/api/v1/runs/": _fixture("run"),
        "/api/v1/findings/": _fixture("finding"),
        "/api/v1/jobs/": _fixture("job"),
        **{f"/api/v1/{name}": _fixture(name) for name in (
            "alerts", "agents", "benchmarks", "findings", "jobs", "models", "projects", "runs", "schedules", "settings",
            "tools", "usage")},
        "/api/v1/apply-policy": _fixture("apply-policy"),
        "/api/v1/learning/rules": _fixture("learning-rules"),
        "/api/v1/mcp/clients": _fixture("mcp-clients"),
        "/api/v1/status": {"engine": {"running": True}, "projects": _fixture("projects")["projects"]},
        "/ui/api/advisor/state": _fixture("advisor-state"),
        "/ui/api/upkeep": _fixture("upkeep"),
    }
    return """((documents, first) => {
  const paths = Object.keys(documents).sort((a, b) => b.length - a.length);
  return (url) => {
    const path = paths.find((one) => url.split("?")[0] === one || (one.endsWith("/") && url.startsWith(one)));
    const answer = path ? { body: documents[path] } : { body: {} };
    if (url.split("?")[0] === first && !globalThis.answer) {
      return new Promise((resolve) => { globalThis.answer = () => resolve(answer); });
    }
    return answer;
  };
})(""" + json.dumps(documents) + ", " + json.dumps(first) + ")"


@pytest.mark.parametrize(("module", "render", "params", "read"), [
    ("jobs", "renderJobs", {}, "/api/v1/jobs"),
    ("projects", "renderProjects", {}, "/api/v1/projects"),
    ("findings", "renderFindings", {}, "/api/v1/projects"),
    ("models", "renderModels", {}, "/api/v1/models"),
    ("usage", "renderUsage", {}, "/api/v1/usage"),
    ("engine", "renderEngine", {}, "/api/v1/status"),
    ("upkeep", "renderUpkeep", {}, "/ui/api/upkeep"),
    ("settings", "renderSettings", {}, "/api/v1/settings"),
    ("overview", "renderOverview", {}, "/api/v1/status"),
    ("project-detail", "renderProjectDetail", {"projectKey": "alpha"}, "/api/v1/projects"),
    ("run-detail", "renderRunDetail", {"runId": "R-1"}, "/api/v1/runs/R-1"),
    ("finding-detail", "renderFindingDetail", {"findingId": "F-1"}, "/api/v1/findings/F-1"),
    ("job-detail", "renderJobDetail", {"jobId": "J-1"}, "/api/v1/jobs/J-1"),
])
def test_every_screen_lets_a_slow_read_end_and_reads_once_more_after_it(
    module: str, render: str, params: dict[str, str], read: str
) -> None:
    """A page that comes back into view, or an event, while a read runs: nothing is cut off and nothing is missed.

    On the Projects screen the rule named a variable of another function, and the first such moment threw.
    """
    data = run_dom(
        f"""
const {{ {render} }} = await load("screens/{module}.js");
document.visibilityState = "visible";
const screen = {render}({{ ...{json.dumps(params)}, setHeaderActions: () => {{}}, eventBus: null }});
document.body.append(screen.element);
const reads = () => requests.filter((one) => one.url.split("?")[0] === {json.dumps(read)}).length;
await settle(30);
const first = reads();
document.dispatchEvent({{ type: "visibilitychange" }});
await settle(50);
const during = reads();
globalThis.answer();
await settle(150);
emit({{ first, during, more: reads() > during }});
screen.destroy();
""",
        routes=_fixture_routes(read),
    )
    assert data["first"] >= 1 and data["during"] == data["first"] and data["more"] is True, data


def test_a_background_read_keeps_what_is_typed_into_a_settings_table() -> None:
    """The cards of `[backends]`, `[budget]` and the others are forms that are always open; a read emptied them."""
    data = run_dom(
        """
const { renderSettings } = await load("screens/settings.js");
const headers = [];
const screen = renderSettings({ setHeaderActions: (nodes) => headers.push(...nodes), eventBus: null });
document.body.append(screen.element, ...headers);
await settle(100);
const field = () => screen.element.querySelector(".agm-settings-map-card-form").querySelector("input");
const typed = field();
typed.value = "4321";
typed.dispatchEvent({ type: "input", bubbles: true });
await screen.refresh();
await settle();
const kept = field() === typed && typed.value === "4321";
headers.find((el) => el.textContent === t("common.refresh")).click();
await settle(50);
emit({ kept, manualRedraws: field() !== typed });
""",
        routes=_fixture_routes("/none"),
    )
    assert data == {"kept": True, "manualRedraws": True}


def test_a_background_read_keeps_the_policy_a_project_owner_is_editing() -> None:
    """The policy card has a draft of its own, so the project page thought that nothing was being edited."""
    data = run_dom(
        """
const { renderProjectDetail } = await load("screens/project-detail.js");
let headers = [];
const screen = renderProjectDetail({
  projectKey: "alpha", setHeaderActions: (nodes) => { headers = nodes; }, eventBus: null });
document.body.append(screen.element);
await settle(100);
byText(t("projectDetail.tabSettings")).click();
await settle();
const box = () => screen.element.querySelector(".agm-apply-policy-form").querySelector("input");
const edited = box();
edited.checked = !edited.checked;
edited.dispatchEvent({ type: "change", bubbles: true });
await screen.refresh();
await settle();
const kept = box() === edited;
headers.find((el) => el.textContent === t("common.refresh")).click();
await settle(50);
emit({ kept, manualRedraws: box() !== edited });
""",
        routes=_fixture_routes("/none"),
    )
    assert data == {"kept": True, "manualRedraws": True}


def test_a_folder_window_ends_with_its_page_and_a_second_one_is_explained() -> None:
    data = run_dom(
        """
const { closePathInputs, pathInput } = await load("components/path-input.js");
const input = document.createElement("input");
const box = document.createElement("div");
box.append(pathInput(input));
document.body.append(box);
byText(t("projects.browseButton")).click();
await settle(20);
const told = document.body.textContent.includes(t("projects.browseAlreadyOpen"));
globalThis.busy = false;
byText(t("projects.browseButton")).click();
await settle(20);
const open = document.querySelectorAll(".agm-dialog").length;
closePathInputs(box);
await settle(20);
emit({ told, open, left: document.querySelectorAll(".agm-dialog").length });
""",
        routes="""(url) => {
          if (url === "/ui/api/folders/pick") {
            return globalThis.busy === false
              ? { body: { status: "UNAVAILABLE", reason: "NO_DISPLAY" } } : { status: 409, body: { error: "busy" } };
          }
          return { body: { path: "/", parent: null, roots: [], home: "/", folders: [], truncated: false } };
        }""",
    )
    assert data == {"told": True, "open": 1, "left": 0}


def test_the_schedule_of_a_disabled_project_is_changed_from_what_is_stored() -> None:
    """The row is shown as off; the dialog has to open on the stored schedule, or saving it would switch it off."""
    data = run_dom(
        """
const { renderSchedulesTab } = await load("screens/project-detail.js");
const { mapSchedulesDocument } = await load("models/jobs.js");
const model = mapSchedulesDocument({ schedules: [{ schedule_id: "audit:a", kind: "audit", project_key: "a",
  cron: "0 4 * * 1", enabled: 1 }] }, "a");
let asked = null;
const tab = renderSchedulesTab(model, { onEditScheduleCron: (row) => { asked = row; }, projectDisabled: true });
document.body.append(tab);
byText(t("jobs.editCron")).click();
emit({ enabled: asked.enabled, same: asked === model.schedules[0] });
"""
    )
    assert data == {"enabled": True, "same": True}


def test_an_alert_about_a_project_named_like_a_builtin_shows_its_name() -> None:
    data = run_dom(
        """
const { alertSubjectLabel } = await load("models/alerts.js");
emit(["constructor", "toString", "Advisor"].map((label) => alertSubjectLabel({ subject: { label } }, t)));
"""
    )
    assert data == ["constructor", "toString", _read_catalog("en")["advisor.title"]]


def test_what_is_typed_after_a_background_read_belongs_to_the_projects_draft() -> None:
    """The read had put a new draft beside a form that went on writing into the old one."""
    data = run_dom(
        """
const { renderProjectDetail } = await load("screens/project-detail.js");
const screen = renderProjectDetail({ projectKey: "alpha", setHeaderActions: () => {}, eventBus: null });
document.body.append(screen.element);
await settle(100);
const tab = (key) => screen.element.querySelectorAll("[role=tab]").find((b) => b.textContent.startsWith(t(key))).click();
tab("projectDetail.tabSettings");
await settle();
const field = () => screen.element.querySelector(".agm-project-settings-form").querySelectorAll("input").find(
  (input) => input.type !== "checkbox");
const typed = field();
typed.focus();
await screen.refresh();
await settle(50);
typed.value = "typed-later";
typed.dispatchEvent({ type: "input", bubbles: true });
typed.blur();
tab("projectDetail.tabRuns");
await settle();
tab("projectDetail.tabSettings");
await settle();
emit({ redrawn: field() !== typed, value: field().value });
""",
        routes=_fixture_routes("/none"),
    )
    assert data == {"redrawn": True, "value": "typed-later"}


def test_a_folder_picked_after_another_decision_survives_the_next_read() -> None:
    """The redraw a decision asks for waited for the folder window, and then took away what the window had brought."""
    data = run_dom(
        _MOUNT_SETTINGS
        + """
byText(t("projects.browseButton"), "button", document.querySelector(".agm-advisor-workspace-form")).click();
await settle();
const mode = byId("agm-settings-advisor-mode-workspace-path");
mode.value = "C:/new";
mode.dispatchEvent({ type: "input" });
byText(t("settings.advisorModeWorkspaceAdd")).click();
await settle();
document.querySelector(".agm-dialog").querySelectorAll("button").at(-1).click();
await settle(100);
globalThis.answerPick({ body: { status: "PICKED", path: "C:/picked" } });
await settle();
await background();
emit(document.querySelectorAll(".agm-advisor-workspace-path").map((el) => el.textContent));
""",
        routes=_SETTINGS_ROUTES,
    )
    assert data == ["C:/picked"]
