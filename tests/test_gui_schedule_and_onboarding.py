"""Tests for plain-language schedules, Add project folder picker, and onboarding."""

from __future__ import annotations

import json
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gui_dom import run_dom  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
UI_ROOT = REPO_ROOT / "src" / "agi_maestro" / "ui"


def _run_node_module(script: str) -> str:
    node = shutil.which("node")
    if node is None:
        pytest.skip("node is not installed")
    completed = subprocess.run(
        [node, "--input-type=module", "-e", script],
        cwd=REPO_ROOT,
        capture_output=True,
        text=True,
        check=False,
        timeout=30,
    )
    assert completed.returncode == 0, (
        f"node exited with {completed.returncode}:\nSTDOUT:\n{completed.stdout}\nSTDERR:\n{completed.stderr}"
    )
    return completed.stdout


def test_schedule_model_parse_build_describe_and_next_run_under_node() -> None:
    """Verify models/schedule.js pure logic: parseCron, buildCron, describeSchedule, nextRun."""
    out = _run_node_module(
        """
        import fs from "node:fs";
        import assert from "node:assert/strict";
        import {
          parseCron,
          buildCron,
          normalizeScheduleSpec,
          describeSchedule,
          nextRun,
          formatNextRun,
          scheduleDisplayName,
        } from "./src/agi_maestro/ui/models/schedule.js";

        const tr = JSON.parse(fs.readFileSync("./src/agi_maestro/ui/i18n/tr.json", "utf8"));
        const en = JSON.parse(fs.readFileSync("./src/agi_maestro/ui/i18n/en.json", "utf8"));
        const makeT = (cat) => (key, params) => {
          const tpl = Object.prototype.hasOwnProperty.call(cat, key) ? cat[key] : key;
          if (!params) return tpl;
          return tpl.replace(/\\{([a-zA-Z0-9_]+)\\}/g, (m, k) => (params[k] !== undefined ? String(params[k]) : m));
        };
        const tTr = makeT(tr);
        const tEn = makeT(en);

        // parseCron & buildCron round-trips
        assert.deepEqual(parseCron("0 4 * * *"), { kind: "daily", time: "04:00" });
        assert.equal(buildCron({ kind: "daily", time: "04:00" }), "0 4 * * *");

        assert.deepEqual(parseCron("30 9 * * 1-5"), { kind: "weekdays", time: "09:30" });
        assert.deepEqual(parseCron("30 9 * * 1,2,3,4,5"), { kind: "weekdays", time: "09:30" });
        assert.equal(buildCron({ kind: "weekdays", time: "09:30" }), "30 9 * * 1-5");

        assert.deepEqual(parseCron("0 4 * * 1"), { kind: "weekly", days: [1], time: "04:00" });
        assert.deepEqual(parseCron("15 22 * * 1,3,7"), { kind: "weekly", days: [1, 3, 0], time: "22:15" });
        assert.equal(buildCron({ kind: "weekly", days: [1, 3, 0], time: "22:15" }), "15 22 * * 0,1,3");

        assert.deepEqual(parseCron("0 6 15 * *"), { kind: "monthly", day: 15, time: "06:00" });
        assert.equal(buildCron({ kind: "monthly", day: 15, time: "06:00" }), "0 6 15 * *");

        assert.deepEqual(parseCron("*/15 * * * *"), { kind: "custom", cron: "*/15 * * * *" });
        assert.equal(buildCron({ kind: "custom", cron: "*/15 * * * *" }), "*/15 * * * *");
        assert.equal(buildCron({ kind: "off" }), null);

        // normalizeScheduleSpec falls back to parseCron when spec is missing
        assert.deepEqual(normalizeScheduleSpec(null, "0 4 * * 1"), { kind: "weekly", days: [1], time: "04:00" });
        assert.deepEqual(normalizeScheduleSpec({ kind: "daily", time: "03:15" }, "0 4 * * 1"), {
          kind: "daily",
          time: "03:15",
        });

        // describeSchedule in Turkish (suffix-free) and English
        assert.equal(describeSchedule({ kind: "weekly", days: [1], time: "04:00" }, tTr, "tr"), "Her Pazartesi · 04:00");
        assert.equal(
          describeSchedule({ kind: "weekly", days: [1], time: "04:00" }, tEn, "en"),
          "Every Monday at 04:00."
        );
        assert.equal(describeSchedule({ kind: "daily", time: "06:00" }, tTr, "tr"), "Her gün · 06:00");
        assert.equal(describeSchedule({ kind: "weekdays", time: "09:30" }, tTr, "tr"), "Hafta içi her gün (Pzt-Cum) · 09:30");
        assert.equal(describeSchedule({ kind: "monthly", day: 1, time: "03:00" }, tTr, "tr"), "Her ayın 1. günü · 03:00");
        assert.equal(describeSchedule({ kind: "off" }, tTr, "tr"), "Kapalı.");
        assert.equal(describeSchedule({ kind: "off" }, tEn, "en"), "Off.");

        // The same sentences name a maintenance or a model-list job, which audits nothing.
        for (const spec of [{ kind: "off" }, { kind: "daily" }, { kind: "weekdays" }, { kind: "weekly", days: [1] },
          { kind: "monthly", day: 1 }, { kind: "custom", cron: "*/5 * * * *" }]) {
          assert.ok(!/audit/i.test(describeSchedule(spec, tEn, "en")), describeSchedule(spec, tEn, "en"));
          assert.ok(!/denetim/i.test(describeSchedule(spec, tTr, "tr")), describeSchedule(spec, tTr, "tr"));
        }

        // Ensure Turkish descriptions never use broken apostrophe time suffixes
        for (const time of ["00:00", "03:00", "04:00", "06:00", "09:30", "12:15", "23:45"]) {
          const s = describeSchedule({ kind: "daily", time }, tTr, "tr");
          assert.ok(s.includes(time), `expected time ${time} in ${s}`);
          assert.ok(!s.includes("'"), `unexpected apostrophe suffix in ${s}`);
        }

        // nextRun calculations (local time)
        // Thursday 2026-12-24 10:00 local
        const thuMorning = new Date(2026, 11, 24, 10, 0, 0, 0);
        const nextDaily = nextRun({ kind: "daily", time: "04:00" }, thuMorning);
        assert.equal(nextDaily.getFullYear(), 2026);
        assert.equal(nextDaily.getMonth(), 11);
        assert.equal(nextDaily.getDate(), 25);
        assert.equal(nextDaily.getHours(), 4);
        assert.equal(nextDaily.getMinutes(), 0);

        // Weekly Monday 04:00 from Thu 2026-12-24 -> Mon 2026-12-28 04:00
        const nextMon = nextRun({ kind: "weekly", days: [1], time: "04:00" }, thuMorning);
        assert.equal(nextMon.getFullYear(), 2026);
        assert.equal(nextMon.getMonth(), 11);
        assert.equal(nextMon.getDate(), 28);
        assert.equal(nextMon.getDay(), 1);
        assert.ok(formatNextRun(nextMon, "en").includes("2026"));
        assert.ok(formatNextRun(nextMon, "tr").includes("2026"));

        // Weekdays from Friday 2026-12-25 18:00 -> Monday 2026-12-28 09:00
        const friEvening = new Date(2026, 11, 25, 18, 0, 0, 0);
        const nextWd = nextRun({ kind: "weekdays", time: "09:00" }, friEvening);
        assert.equal(nextWd.getDate(), 28);
        assert.equal(nextWd.getDay(), 1);

        // Monthly on day 31 from 2026-01-31 10:00 -> skips Feb (28 days) -> 2026-03-31 04:00
        const jan31 = new Date(2026, 0, 31, 10, 0, 0, 0);
        const nextM31 = nextRun({ kind: "monthly", day: 31, time: "04:00" }, jan31);
        assert.equal(nextM31.getFullYear(), 2026);
        assert.equal(nextM31.getMonth(), 2);
        assert.equal(nextM31.getDate(), 31);

        assert.equal(nextRun({ kind: "off" }, thuMorning), null);
        assert.equal(nextRun({ kind: "custom", cron: "*/15 * * * *" }, thuMorning), null);

        // Readable global schedule names
        assert.equal(scheduleDisplayName({ scheduleId: "maintenance", kind: "maintenance" }, tEn), "Maintenance and cleanup");
        assert.equal(scheduleDisplayName({ scheduleId: "model_sync", kind: "model_sync" }, tTr), "Model listesini güncelle");
        console.log("OK");
        """
    )
    assert out.strip() == "OK"


def test_project_register_payload_and_schedule_mapping_under_node() -> None:
    """Verify buildProjectRegisterPayload optional fields and mapSchedulesDocument spec derivation."""
    out = _run_node_module(
        """
        import assert from "node:assert/strict";
        import { buildProjectRegisterPayload } from "./src/agi_maestro/ui/models/decisions.js";
        import { mapSchedulesDocument } from "./src/agi_maestro/ui/models/jobs.js";

        // Folder-only registration omits empty key/name/cron and includes schedule_enabled when boolean
        assert.deepEqual(
          buildProjectRegisterPayload({ path: "/repos/app" }),
          { path: "/repos/app" }
        );
        assert.deepEqual(
          buildProjectRegisterPayload({ path: "/repos/app", scheduleEnabled: false }),
          { path: "/repos/app", schedule_enabled: false }
        );
        assert.deepEqual(
          buildProjectRegisterPayload({
            key: "app",
            path: "/repos/app",
            name: "My App",
            cron: "0 4 * * 1",
            scheduleEnabled: true,
          }),
          {
            path: "/repos/app",
            key: "app",
            name: "My App",
            cron: "0 4 * * 1",
            schedule_enabled: true,
          }
        );

        // mapSchedulesDocument keeps server spec or derives spec from cron when missing
        const mapped = mapSchedulesDocument({
          schedules: [
            {
              schedule_id: "audit:alpha",
              kind: "audit",
              project_key: "alpha",
              cron: "0 4 * * 1",
              enabled: true,
            },
            {
              schedule_id: "maintenance",
              kind: "maintenance",
              project_key: null,
              cron: "15 3 * * *",
              spec: { kind: "daily", time: "03:15" },
              enabled: true,
            },
          ],
          count: 2,
        });
        assert.deepEqual(mapped.schedules[0].spec, { kind: "weekly", days: [1], time: "04:00" });
        assert.deepEqual(mapped.schedules[1].spec, { kind: "daily", time: "03:15" });
        console.log("OK");
        """
    )
    assert out.strip() == "OK"


def test_wp5_gui_contract_and_terminal_text_cleanup() -> None:
    """Verify the routes, components, screens, and removal of unnecessary terminal redirects."""
    api_src = (UI_ROOT / "api.js").read_text(encoding="utf-8")
    for required in (
        "/ui/api/folders/pick",
        "/ui/api/folders",
        "/ui/api/folders/describe",
        "export function pickFolder(",
        "export function listFolders(",
        "export function describeFolder(",
    ):
        assert required in api_src, f"api.js missing {required}"

    projects_src = (UI_ROOT / "screens" / "projects.js").read_text(encoding="utf-8")
    for required in (
        "pathWithBrowse(pathInput",
        "schedulePicker",
        "renderGettingStartedCard",
        "openFirstAuditOfferDialog",
        "projects.moreOptionsToggle",
        "projects.firstAuditTitle",
        "describeFolder",
        "400",
        "error.status === 404",
    ):
        assert required in projects_src, f"screens/projects.js missing {required}"

    # One path field with "Browse…" wherever the owner names a folder: the project, and the advisor's workspace.
    path_src = (UI_ROOT / "components" / "path-input.js").read_text(encoding="utf-8")
    for required in (
        "pickFolder(",
        "openFolderPickerDialog(",
        "projects.browseButton",
        "projects.browseWaiting",
        "error.status === 404",
        "error.status === 409",
    ):
        assert required in path_src, f"components/path-input.js missing {required}"
    settings_src = (UI_ROOT / "screens" / "settings.js").read_text(encoding="utf-8")
    assert settings_src.count("pathWithBrowse(pathInput") == 2
    panel_src = (UI_ROOT / "components" / "advisor-panel.js").read_text(encoding="utf-8")
    assert "pathInput(workspaceInput" in panel_src

    project_detail_src = (UI_ROOT / "screens" / "project-detail.js").read_text(encoding="utf-8")
    assert "fieldSchedulesCount" not in project_detail_src, (
        "Project summary card must no longer render fieldSchedulesCount"
    )
    for required in (
        "renderAutoAuditCard",
        "projectDetail.autoAuditHeading",
        "projectDetail.autoAuditTurnOff",
        "projectDetail.autoAuditTurnOn",
        "projectDetail.changeSchedule",
        "describeSchedule(",
        "scheduleDisplayName(",
    ):
        assert required in project_detail_src, f"screens/project-detail.js missing {required}"

    jobs_src = (UI_ROOT / "screens" / "jobs.js").read_text(encoding="utf-8")
    for required in ("describeSchedule(", "scheduleDisplayName("):
        assert required in jobs_src, f"screens/jobs.js missing {required}"

    overview_src = (UI_ROOT / "screens" / "overview.js").read_text(encoding="utf-8")
    for required in ("renderGettingStartedCard", "computeOnboardingState", "openRegisterProjectDialog"):
        assert required in overview_src, f"screens/overview.js missing {required}"

    decision_dialog_src = (UI_ROOT / "components" / "decision-dialog.js").read_text(encoding="utf-8")
    for required in ("schedulePicker(", "buildScheduleDisablePayload("):
        assert required in decision_dialog_src, f"components/decision-dialog.js missing {required}"

    en = json.loads((UI_ROOT / "i18n" / "en.json").read_text(encoding="utf-8"))
    tr = json.loads((UI_ROOT / "i18n" / "tr.json").read_text(encoding="utf-8"))

    # Keys that used to send GUI users to the terminal must now point to GUI actions.
    gui_keys = (
        "overview.projectsEmptyBody",
        "projects.emptyBody",
        "models.routingEmptyBody",
        "models.advisorNotSetBody",
        "models.advisorNoSnapshotBody",
        "models.advisorNotInSnapshotBody",
        "models.discoveryEmptyBody",
        "advisor.unconfiguredBody",
        "advisor.unsupportedBody",
        "advisor.errorNoAdvisor",
        "alerts.code.autostartMissing.remedy",
        "alerts.code.advisorMissing.remedy",
        "alerts.code.advisorPanelUnsupported.remedy",
        "alerts.code.toolMissing.remedy",
        "alerts.code.diskLow.remedy",
    )
    for key in gui_keys:
        for lang, cat in (("en", en), ("tr", tr)):
            val = cat[key].lower()
            assert "agimaestro " not in val, f"{lang}.json[{key}] still tells user to run CLI: {cat[key]}"
            assert "terminal" not in val, f"{lang}.json[{key}] still tells user to use terminal: {cat[key]}"

    assert en["jobs.editCron"] == "Change schedule"
    assert tr["jobs.editCron"] == "Zamanlamayı değiştir"


# --- the folder picker and the onboarding card, mounted on the small DOM of gui_fake_dom.mjs --------------------------

_FOLDER_ROUTES = """(url) => {
  if (!url.startsWith("/ui/api/folders")) return undefined;
  const path = new URL(url, "http://x").searchParams.get("path") || "";
  if (path === "C:/typed-wrong") return { status: 400, body: { error: "unreadable" } };
  const here = path || "C:/home";
  return { body: { path: here, parent: "C:/", home: "C:/home", roots: [],
    folders: [{ name: "inside " + here, path: here + "/sub" }] } };
}"""


def test_a_folder_picker_with_an_unreadable_start_path_opens_at_home_and_keeps_the_keyboard() -> None:
    data = run_dom(
        """
const { openFolderPickerDialog } = await load("components/folder-picker-dialog.js");
let chosen = null;
openFolderPickerDialog({ startPath: "C:/typed-wrong", onChoose: (path) => { chosen = path; } });
const choose = byText(t("projects.folderChoose"));
const early = choose.disabled;
await settle(100);
const item = () => document.querySelector(".agm-folder-item");
const home = item() && item().textContent;
item().focus();
item().click();
await settle();
const kept = document.activeElement === item();
const inside = item().textContent;
choose.click();
emit({ early, home, kept, inside, chosen });
""",
        routes=_FOLDER_ROUTES,
    )
    assert data == {
        "early": True,
        "home": "inside C:/home",
        "kept": True,
        "inside": "inside C:/home/sub",
        "chosen": "C:/home/sub",
    }


def test_the_choose_button_stays_off_while_no_folder_could_be_listed() -> None:
    data = run_dom(
        """
const { openFolderPickerDialog } = await load("components/folder-picker-dialog.js");
openFolderPickerDialog({ startPath: "C:/typed-wrong" });
await settle(100);
emit({ disabled: byText(t("projects.folderChoose")).disabled, asked: requests.length });
""",
        routes="(url) => ({ status: 400, body: {} })",
    )
    # The typed path, then the home folder once; no loop.
    assert data == {"disabled": True, "asked": 2}


def test_the_getting_started_card_survives_a_poll_and_offers_an_enabled_project() -> None:
    data = run_dom(
        """
const { renderOverview } = await load("screens/overview.js");
const screen = renderOverview({ setHeaderActions: () => {} });
document.body.append(screen.element);
await settle(100);
const start = byText(t("onboarding.step2Action"), "button", screen.element);
start.focus();
await screen.refresh();
await settle();
const same = byText(t("onboarding.step2Action"), "button", screen.element) === start;
const focused = document.activeElement === start;
start.click();
await settle();
emit({ same, focused, dialog: document.querySelector(".agm-dialog").textContent });
""",
        routes="""(url) => url === "/api/v1/status" ? { body: { engine: { running: true }, projects: [
          { project_key: "off", display_name: "Switched Off", enabled: 0 },
          { project_key: "on", display_name: "Still On", enabled: 1 }] } } : undefined""",
    )
    assert data["same"] is True and data["focused"] is True
    assert "Still On" in data["dialog"] and "Switched Off" not in data["dialog"]


def test_a_periodic_read_never_restarts_a_slow_one() -> None:
    """An answer that takes longer than the interval was cut off by the next read, so the screen never got one."""
    data = run_dom(
        """
const { renderJobs } = await load("screens/jobs.js");
const listeners = new Set();
const bus = { isConnected: () => true, subscribe: (fn) => (listeners.add(fn), () => listeners.delete(fn)) };
const screen = renderJobs({ setHeaderActions: () => {}, eventBus: bus });
document.body.append(screen.element);
const reads = () => requests.filter((one) => one.url.startsWith("/api/v1/jobs")).length;
await settle(20);
const first = reads();
for (const listener of listeners) listener({ event: "job", data: {} });
await settle(400);
const during = reads();
globalThis.answer();
await settle(100);
emit({ first, during, after: reads() });
screen.destroy();
""",
        routes="""(url) => {
          if (!url.startsWith("/api/v1/jobs")) return { body: {} };
          if (globalThis.answer) return { body: { jobs: [] } };
          return new Promise((resolve) => { globalThis.answer = () => resolve({ body: { jobs: [] } }); });
        }""",
    )
    # The event waits for the running read to end, and then asks once more: nothing is cut off and nothing is missed.
    assert data == {"first": 1, "during": 1, "after": 2}


@pytest.mark.parametrize(("languages", "chosen", "expected"), [
    (["tr-TR", "en-US"], None, "tr"),
    (["en-GB", "tr"], None, "en"),
    (["de-DE", "tr"], None, "tr"),  # the first one the program has
    (["ja-JP"], None, "en"),
    ([], None, "en"),
    (["en-US"], "tr", "tr"),  # the owner's own choice comes before the browser's
])
def test_the_page_opens_in_the_browsers_language(languages: list[str], chosen: str | None, expected: str) -> None:
    """Everyone got Turkish, whatever their browser asked for."""
    data = run_dom(
        f"""
const stored = {json.dumps(chosen)};
Object.defineProperty(globalThis, "navigator", {{ value: {{ languages: {json.dumps(languages)} }}, configurable: true }});
window.localStorage.getItem = () => stored;
emit({{ locale: await i18n.initI18n(), lang: document.documentElement.lang }});
"""
    )
    assert data == {"locale": expected, "lang": expected}
