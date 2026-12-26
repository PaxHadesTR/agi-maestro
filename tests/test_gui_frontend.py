"""Hermetic static checks for the GUI front end (ADR 0018, docs/gui-design.md).

These tests inspect the package data under ``src/agi_maestro/ui/`` without starting a browser or the Engine:
- Catalog parity between ``tr.json`` and ``en.json``, non-empty strings, matching placeholders, and ``t("...")`` key
  coverage across all JS modules.
- Strict CSP and XSS hygiene: no ``innerHTML``/``outerHTML``/``insertAdjacentHTML``, no ``eval(``/``new Function``,
  no inline ``<script>``/``<style>``/``style=``/``on*=``, and no external ``http://`` or ``https://`` URLs.
- Relative ES module import resolution, icon inventory and SVG contract, and ``index.html`` asset references.
"""

from __future__ import annotations

import json
import re
import sys
import xml.etree.ElementTree as ET
from html.parser import HTMLParser
from pathlib import Path
from typing import Any

sys.path.insert(0, str(Path(__file__).resolve().parent))

from gui_dom import run_dom  # noqa: E402

REPO_ROOT = Path(__file__).resolve().parent.parent
UI_ROOT = REPO_ROOT / "src" / "agi_maestro" / "ui"
GUI_FIXTURES_DIR = REPO_ROOT / "tests" / "fixtures" / "gui"

EXPECTED_ICONS: tuple[str, ...] = (
    "home",
    "folder",
    "bug",
    "list-check",
    "cpu",
    "chart-bar",
    "server",
    "settings",
    "message-circle",
    "sidebar-collapse",
    "sidebar-expand",
    "alert-triangle",
    "alert-circle",
    "info-circle",
    "check",
    "x",
    "lock",
    "log-out",
    "globe",
    "chevron-right",
    "external-link",
    "refresh",
    "copy",
    "download",
    "chevron-down",
    "plus",
    "send",
    "square",
    "edit",
    "trash",
    "bell",
)

EXPECTED_COMPONENTS: tuple[str, ...] = (
    "advisor-panel.js",
    "alert-list.js",
    "alerts-popover.js",
    "apply-policy-card.js",
    "button.js",
    "badge.js",
    "chips-input.js",
    "metric.js",
    "card.js",
    "decision-dialog.js",
    "list.js",
    "table.js",
    "field.js",
    "folder-picker-dialog.js",
    "getting-started-card.js",
    "dialog.js",
    "modal-stack.js",
    "path-input.js",
    "schedule-picker.js",
    "side-sheet.js",
    "toast.js",
    "empty.js",
    "icon.js",
)

EXPECTED_SCREENS: tuple[str, ...] = (
    "first-run.js",
    "sign-in.js",
    "shell.js",
    "overview.js",
    "alerts.js",
    "projects.js",
    "project-detail.js",
    "project-runtime.js",
    "run-detail.js",
    "findings.js",
    "finding-detail.js",
    "jobs.js",
    "job-detail.js",
    "models.js",
    "usage.js",
    "engine.js",
    "upkeep.js",
    "settings.js",
)

EXPECTED_MODELS: tuple[str, ...] = (
    "advisor.js",
    "alerts.js",
    "apply-policy.js",
    "decisions.js",
    "projects.js",
    "run.js",
    "findings.js",
    "finding-detail.js",
    "jobs.js",
    "job-detail.js",
    "models.js",
    "schedule.js",
    "usage.js",
    "engine.js",
    "upkeep.js",
    "integrations.js",
    "settings.js",
)

EXPECTED_GUI_FIXTURES: tuple[str, ...] = (
    "advisor-state.json",
    "advisor-conversation.json",
    "advisor-proposals.json",
    "alerts.json",
    "apply-policy.json",
    "decision-preview.json",
    "discovered-projects.json",
    "projects.json",
    "project-settings.json",
    "routine-previews.json",
    "runtime-previews.json",
    "runtime-sources.json",
    "runs.json",
    "send-previews.json",
    "run.json",
    "findings.json",
    "finding.json",
    "schedules.json",
    "context.json",
    "benchmarks.json",
    "learning-rules.json",
    "jobs.json",
    "job.json",
    "execution-job.json",
    "mcp-clients.json",
    "models.json",
    "notifications.json",
    "offmachine-previews.json",
    "operation-previews.json",
    "agents.json",
    "usage.json",
    "tools.json",
    "upkeep.json",
    "settings.json",
)

FORBIDDEN_CODE_TOKENS: tuple[str, ...] = (
    "innerHTML",
    "outerHTML",
    "insertAdjacentHTML",
    "document.write",
    "eval(",
    "new Function",
)

_T_CALL_RE = re.compile(r"""\bt\(\s*(['"])([^'"\n]+)\1""")
_PLACEHOLDER_RE = re.compile(r"\{([a-zA-Z0-9_]+)\}")
_IMPORT_RE = re.compile(
    r"""(?:^|\n)\s*(?:import|export)\b[^;]*?\bfrom\s+(['"])(\.\.?/[^'"]+)\1"""
)
_BARE_IMPORT_RE = re.compile(r"""(?:^|\n)\s*import\s+(['"])(\.\.?/[^'"]+)\1""")
_ICON_CALL_RE = re.compile(r"""\bicon\(\s*(['"])([a-z0-9-]+)\1""")
_ICON_PROP_RE = re.compile(r"""\b(?:iconName|icon)\s*:\s*(['"])([a-z0-9-]+)\1""")
_STYLE_ATTR_RE = re.compile(r"""(?i)\bstyle\s*=\s*['"]""")
_ON_ATTR_RE = re.compile(r"""(?i)\bon[a-z]+\s*=\s*['"]""")
_URL_RE = re.compile(r"""https?://[^\s"'<>)]+""", re.IGNORECASE)
_SVG_NS_URL = "http://www.w3.org/2000/svg"
_STATUS_KEYS_BLOCK_RE = re.compile(
    r"export\s+const\s+STATUS_KEYS\s*=\s*Object\.freeze\(\{(.*?)\r?\n\}\);",
    re.DOTALL,
)
_STATUS_SECTION_RE = re.compile(r"(\w+)\s*:\s*Object\.freeze\(\{(.*?)\}\)", re.DOTALL)
_JS_STRING_PROP_RE = re.compile(r"""(\w+)\s*:\s*(['"])([^'"\n]+)\2""")
_OUTLINE_NONE_RE = re.compile(r"\boutline\s*:\s*(?:none|0)\b", re.IGNORECASE)

# Fixture copied from the real GET /api/v1/status builders:
# EngineApi.status_document() / engine_document() (src/agi_maestro/engine/api.py),
# AuditorMCPDispatcher._handle_agimaestro_get_status() / _status_projects() (src/agi_maestro/mcp_server.py),
# jobs.state_counts() / jobs.job_summary() (src/agi_maestro/engine/jobs.py),
# verification.get_quality_report() (src/agi_maestro/verification.py), and
# recovery.check_disk_space() (src/agi_maestro/recovery.py).
STATUS_DOCUMENT_FIXTURE: dict[str, Any] = {
    "engine": {
        "running": True,
        "pid": 4242,
        "version": "0.1.0.dev0",
        "started_at": "2026-12-12T08:00:00+00:00",
        "uptime_seconds": 7200.5,
        "api_port": 51234,
        "counts": {
            "QUEUED": 0,
            "RUNNING": 1,
            "WAITING": 0,
            "SUCCEEDED": 3,
            "FAILED": 0,
            "CANCELLED": 0,
            "NEEDS_ATTENTION": 1,
        },
        "running_jobs": [
            {
                "job_id": "JOB-20261212T100000Z-1a2b3c4d",
                "kind": "audit",
                "project_key": "alpha",
                "state": "RUNNING",
                "step": "verify",
                "priority": 0,
                "attempts": 1,
                "max_attempts": 3,
                "not_before": None,
                "pid": 4300,
                "cancel_requested": False,
                "created_at": "2026-12-12T10:00:00.000000+00:00",
                "started_at": "2026-12-12T10:00:01.000000+00:00",
                "finished_at": None,
                "updated_at": "2026-12-12T10:01:00.000000+00:00",
                "error": None,
            }
        ],
        "autostart": {
            "installed": True,
            "other_installation": False,
            "enabled": True,
            "platform": "windows",
            "last_result": "0",
            # `probe_failed` is the one field the API derives: a probe that answered carries no flag, a failed one
            # carries it (engine-a-4), and the view model reads it either way.
            "probe_failed": False,
        },
        "maintenance_runs": [
            {
                "job_id": "JOB-20261212T070000Z-maint001",
                "state": "SUCCEEDED",
                "started_at": "2026-12-12T07:00:00.000000+00:00",
                "finished_at": "2026-12-12T07:00:12.000000+00:00",
                "counts": {
                    "deleted": 4,
                    "missing_images": 0,
                    "osv_refreshed": 2,
                    "osv_failed": 0,
                },
            }
        ],
    },
    "projects": [
        {
            "project_key": "alpha",
            "display_name": "Alpha",
            "repo_path": "/repos/alpha",
            "enabled": 1,
            "health_status": "HEALTHY",
            "latest_run_id": "RUN-20261212T090000Z",
            "latest_run_status": "READY_FOR_REVIEW",
            "latest_started_at": "2026-12-12 09:00:00",
            "latest_finished_at": "2026-12-12 09:05:12",
            "engine_job_id": "JOB-20261212T090000Z-deadbeef",
            "engine_job_state": "NEEDS_ATTENTION",
            "engine_job_reason": "Repository rubric changed; approve in terminal.",
            "lost_process": True,
            "latest_delivery": None,
            "latest_audit_log": None,
            "repo_rubric": {"state": "absent", "approve_command": "agimaestro rubric approve alpha"},
            "repo_suppressions": {"state": "absent", "approve_command": "agimaestro suppressions approve alpha"},
        },
        {
            "project_key": "beta",
            "display_name": "Beta",
            "repo_path": "/repos/beta",
            "enabled": 1,
            "health_status": "HEALTHY",
            "latest_run_id": None,
            "latest_run_status": None,
            "latest_started_at": None,
            "latest_finished_at": None,
            "engine_job_id": None,
            "engine_job_state": None,
            "latest_delivery": None,
            "latest_audit_log": None,
            "repo_rubric": {"state": "absent", "approve_command": "agimaestro rubric approve beta"},
            "repo_suppressions": {"state": "absent", "approve_command": "agimaestro suppressions approve beta"},
        },
    ],
    "disk": {
        "ok": True,
        "path": "/data",
        "free_mb": 20480.0,
        "total_mb": 102400.0,
        "min_free_mb": 10,
    },
    "recent_events": [],
    "recent_events_next_offset": None,
    "quality_metrics": {
        "run_count": 1,
        "summary": {
            "total_primary_candidates": 5,
            "confirmed_findings": 3,
            "partially_confirmed_findings": 1,
            "rejected_findings": 1,
            "unverifiable_findings": 0,
        },
        "history": [
            {
                "metric_id": 1,
                "project_key": "alpha",
                "audit_run_id": "RUN-20261212T090000Z",
                "verification_run_id": "VRUN-1",
                "total_primary_candidates": 5,
                "verifier_discovered_candidates": 0,
                "confirmed_findings": 3,
                "partially_confirmed_findings": 1,
                "rejected_findings": 1,
                "unverifiable_findings": 0,
            }
        ],
    },
    "verification_queue": {},
    "models": None,
    "notifications": [],
    "weekly_advisor_report": None,
    "embeddings": {
        "choice": "deterministic",
        "answered": True,
        "provider": "deterministic",
        "model": None,
        "notice": None,
        # The configured remote provider's record (ADR 0021 §2): never its key.
        "remote": {
            "configured": True,
            "name": "work",
            "preset": "openai",
            "base_url": "https://api.openai.com/v1",
            "model": "text-embedding-3-small",
            "host": "api.openai.com",
            "daily_limit": 2000,
            "key_present": True,
            "requests_today": 12,
            "limit_reached": False,
            "interchangeable": False,
        },
    },
    "learning": {
        "auto_suppress": {"enabled": False},
        "rules": 0,
        "active_rules": 0,
        "tombstones": 0,
        "suppressed_findings": 0,
        "rules_command": "agimaestro learning rules",
    },
}


def _iter_ui_files() -> list[Path]:
    return sorted(p for p in UI_ROOT.rglob("*") if p.is_file())


def _iter_js_files() -> list[Path]:
    return sorted(UI_ROOT.rglob("*.js"))


def _read_catalog(lang: str) -> dict[str, str]:
    path = UI_ROOT / "i18n" / f"{lang}.json"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"{path.name} must be a JSON object"
    return data


def _strip_ui_prefix(ref: str) -> str:
    if ref.startswith("/ui/"):
        return ref[len("/ui/") :]
    return ref.lstrip("./")


def _parse_named_keys(source: str, const_name: str) -> dict[str, dict[str, str]]:
    block_re = re.compile(
        rf"export\s+const\s+{re.escape(const_name)}\s*=\s*Object\.freeze\(\{{(.*?)\r?\n\}}\);",
        re.DOTALL,
    )
    block_match = block_re.search(source)
    assert block_match is not None, f"{const_name} declaration not found"
    sections: dict[str, dict[str, str]] = {}
    for sec_match in _STATUS_SECTION_RE.finditer(block_match.group(1)):
        sec_name = sec_match.group(1)
        props = {m.group(1): m.group(3) for m in _JS_STRING_PROP_RE.finditer(sec_match.group(2))}
        sections[sec_name] = props
    return sections


def _load_gui_fixture(filename: str) -> dict[str, Any]:
    path = GUI_FIXTURES_DIR / filename
    assert path.is_file(), f"Missing GUI fixture: {filename}"
    data = json.loads(path.read_text(encoding="utf-8"))
    assert isinstance(data, dict), f"Fixture {filename} must be a JSON object"
    return data


def _verify_model_keys(
    model_filename: str,
    const_name: str,
    section_targets: dict[str, dict[str, Any]],
) -> None:
    source = (UI_ROOT / "models" / model_filename).read_text(encoding="utf-8")
    sections = _parse_named_keys(source, const_name)
    assert set(sections.keys()) == set(section_targets.keys()), (
        f"{model_filename}:{const_name} sections mismatch: "
        f"model={sorted(sections.keys())}, fixture={sorted(section_targets.keys())}"
    )
    for section_name, mapping in sections.items():
        assert mapping, f"{const_name}.{section_name} must not be empty"
        target = section_targets[section_name]
        for prop_name, wire_key in mapping.items():
            assert wire_key in target, (
                f"{model_filename}: {const_name}.{section_name}.{prop_name} references '{wire_key}', "
                f"which is absent from its GUI fixture"
            )
    ref_re = re.compile(rf"\b{re.escape(const_name)}\.(\w+)\.(\w+)\b")
    for match in ref_re.finditer(source):
        sec_name, prop_name = match.group(1), match.group(2)
        assert sec_name in sections and prop_name in sections[sec_name], (
            f"Unknown key reference in {model_filename}: {const_name}.{sec_name}.{prop_name}"
        )


def _parse_status_keys(source: str) -> dict[str, dict[str, str]]:
    block_match = _STATUS_KEYS_BLOCK_RE.search(source)
    assert block_match is not None, "STATUS_KEYS declaration not found in status-model.js"
    sections: dict[str, dict[str, str]] = {}
    for sec_match in _STATUS_SECTION_RE.finditer(block_match.group(1)):
        sec_name = sec_match.group(1)
        props = {m.group(1): m.group(3) for m in _JS_STRING_PROP_RE.finditer(sec_match.group(2))}
        sections[sec_name] = props
    return sections


class _IndexHtmlInspector(HTMLParser):
    """Collect links, scripts, styles and forbidden inline attributes from index.html."""

    def __init__(self) -> None:
        super().__init__()
        self.links: list[dict[str, str | None]] = []
        self.scripts: list[dict[str, str | None]] = []
        self.style_tags: int = 0
        self.forbidden_attrs: list[tuple[str, str]] = []
        self._in_script = False
        self._script_chunks: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        lowered = tag.lower()
        attr_map = {k.lower(): v for k, v in attrs}
        for name in attr_map:
            if name == "style" or name.startswith("on"):
                self.forbidden_attrs.append((lowered, name))
        if lowered == "link":
            self.links.append(attr_map)
        elif lowered == "script":
            self._in_script = True
            self._script_chunks = []
            self.scripts.append(attr_map)
        elif lowered == "style":
            self.style_tags += 1

    def handle_data(self, data: str) -> None:
        if self._in_script:
            self._script_chunks.append(data)

    def handle_endtag(self, tag: str) -> None:
        if tag.lower() == "script" and self._in_script:
            self.scripts[-1]["_inline_body"] = "".join(self._script_chunks)
            self._in_script = False
            self._script_chunks = []


def test_required_structure_and_design_doc_exist() -> None:
    assert (REPO_ROOT / "docs" / "gui-design.md").is_file()
    for rel in (
        "index.html",
        "app.js",
        "router.js",
        "api.js",
        "status-model.js",
        "i18n.js",
        "i18n/tr.json",
        "i18n/en.json",
        "styles/tokens.css",
        "styles/base.css",
        "styles/layout.css",
        "styles/components.css",
        "icons/README.md",
    ):
        assert (UI_ROOT / rel).is_file(), f"Missing required UI file: {rel}"

    for name in EXPECTED_COMPONENTS:
        assert (UI_ROOT / "components" / name).is_file(), f"Missing component: {name}"

    for name in EXPECTED_SCREENS:
        assert (UI_ROOT / "screens" / name).is_file(), f"Missing screen: {name}"

    for name in EXPECTED_MODELS:
        assert (UI_ROOT / "models" / name).is_file(), f"Missing model module: {name}"

    assert (GUI_FIXTURES_DIR / "README.md").is_file(), "Missing GUI fixtures README.md"
    for name in EXPECTED_GUI_FIXTURES:
        assert (GUI_FIXTURES_DIR / name).is_file(), f"Missing GUI fixture: {name}"


def test_i18n_catalogs_match_and_cover_every_js_key() -> None:
    tr = _read_catalog("tr")
    en = _read_catalog("en")

    assert set(tr.keys()) == set(en.keys()), (
        f"Catalog key mismatch: tr-only={sorted(set(tr) - set(en))}, "
        f"en-only={sorted(set(en) - set(tr))}"
    )
    assert len(tr) > 0

    for lang, catalog in (("tr", tr), ("en", en)):
        for key, value in catalog.items():
            assert isinstance(value, str) and value.strip(), f"Empty value in {lang}.json for key '{key}'"

    for key in tr:
        tr_placeholders = set(_PLACEHOLDER_RE.findall(tr[key]))
        en_placeholders = set(_PLACEHOLDER_RE.findall(en[key]))
        assert tr_placeholders == en_placeholders, (
            f"Placeholder mismatch for '{key}': tr={sorted(tr_placeholders)}, en={sorted(en_placeholders)}"
        )

    used_keys: set[str] = set()
    for js_file in _iter_js_files():
        text = js_file.read_text(encoding="utf-8")
        for match in _T_CALL_RE.finditer(text):
            used_keys.add(match.group(2))

    assert used_keys, "Expected at least one t('...') lookup in ui/**/*.js"
    missing_tr = sorted(k for k in used_keys if k not in tr)
    missing_en = sorted(k for k in used_keys if k not in en)
    assert not missing_tr, f"Missing keys in tr.json: {missing_tr}"
    assert not missing_en, f"Missing keys in en.json: {missing_en}"


def test_no_forbidden_dom_eval_or_inline_constructs() -> None:
    for path in _iter_ui_files():
        text = path.read_text(encoding="utf-8")
        rel = path.relative_to(UI_ROOT).as_posix()

        for token in FORBIDDEN_CODE_TOKENS:
            assert token not in text, f"Forbidden token '{token}' found in {rel}"

        assert not _STYLE_ATTR_RE.search(text), f"Inline style= attribute found in {rel}"

        if path.suffix.lower() in (".html", ".svg"):
            assert not _ON_ATTR_RE.search(text), f"Inline event handler attribute found in {rel}"
            assert "<style" not in text.lower(), f"Inline <style> element found in {rel}"

        if path.suffix.lower() == ".svg":
            assert "<script" not in text.lower(), f"<script> element found in SVG {rel}"


def _find_unexpected_urls(rel: str, text: str) -> list[tuple[int, str]]:
    """Return ``(line_no, url)`` pairs for disallowed http(s) URLs in a UI file.

    Only the fixed W3C SVG XML namespace identifier (``http://www.w3.org/2000/svg``) is
    permitted, and only inside ``.svg`` assets or ``components/svg.js`` (plus HTML comments
    in ``icons/README.md``). Every other ``http://`` or ``https://`` URL is forbidden.
    """
    violations: list[tuple[int, str]] = []
    suffix = Path(rel).suffix.lower()
    for line_no, line in enumerate(text.splitlines(), start=1):
        if rel == "icons/README.md" and line.lstrip().startswith("<!--"):
            continue
        for match in _URL_RE.finditer(line):
            found = match.group(0)
            if found == _SVG_NS_URL and (suffix == ".svg" or rel == "components/svg.js"):
                continue
            violations.append((line_no, found))
    return violations


def test_no_external_urls_in_ui() -> None:
    for path in _iter_ui_files():
        rel = path.relative_to(UI_ROOT).as_posix()
        violations = _find_unexpected_urls(rel, path.read_text(encoding="utf-8"))
        assert not violations, (
            f"Unexpected URL '{violations[0][1]}' in {rel}:{violations[0][0]}"
        )


def test_external_url_check_rejects_other_http_urls() -> None:
    assert (
        _find_unexpected_urls(
            "components/svg.js",
            'export const SVG_NS = "http://www.w3.org/2000/svg";\n',
        )
        == []
    )
    assert _find_unexpected_urls(
        "components/other.js",
        'const ns = "http://www.w3.org/2000/svg";\n',
    ) == [(1, "http://www.w3.org/2000/svg")]
    assert _find_unexpected_urls(
        "components/svg.js",
        'export const OTHER = "http://example.invalid/asset.js";\n',
    ) == [(1, "http://example.invalid/asset.js")]
    assert _find_unexpected_urls(
        "components/svg.js",
        'export const EXTENDED = "http://www.w3.org/2000/svg/extra";\n',
    ) == [(1, "http://www.w3.org/2000/svg/extra")]
    assert _find_unexpected_urls(
        "screens/usage.js",
        'const cdn = "https://cdn.example.invalid/lib.js";\n',
    ) == [(1, "https://cdn.example.invalid/lib.js")]


def test_relative_es_module_imports_resolve() -> None:
    for js_file in _iter_js_files():
        text = js_file.read_text(encoding="utf-8")
        rel = js_file.relative_to(UI_ROOT).as_posix()
        imports = [m.group(2) for m in _IMPORT_RE.finditer(text)] + [
            m.group(2) for m in _BARE_IMPORT_RE.finditer(text)
        ]
        for spec in imports:
            target = (js_file.parent / spec).resolve()
            assert target.is_file(), f"Broken relative import '{spec}' in {rel}"
            assert target.is_relative_to(UI_ROOT.resolve()), f"Import escapes ui/: '{spec}' in {rel}"


def test_icons_exist_are_documented_and_match_svg_contract() -> None:
    icons_dir = UI_ROOT / "icons"
    readme_text = (icons_dir / "README.md").read_text(encoding="utf-8")

    for name in EXPECTED_ICONS:
        svg_path = icons_dir / f"{name}.svg"
        assert svg_path.is_file(), f"Missing required icon: {name}.svg"
        assert f"`{name}`" in readme_text or f"{name}.svg" in readme_text, (
            f"Icon '{name}' is not listed in icons/README.md"
        )

    referenced_icons: set[str] = set()
    for js_file in _iter_js_files():
        text = js_file.read_text(encoding="utf-8")
        for regex in (_ICON_CALL_RE, _ICON_PROP_RE):
            for match in regex.finditer(text):
                referenced_icons.add(match.group(2))

    assert referenced_icons, "Expected icon references in ui/**/*.js"
    for name in sorted(referenced_icons):
        assert (icons_dir / f"{name}.svg").is_file(), f"Referenced icon '{name}' does not exist"

    svg_files = sorted(icons_dir.glob("*.svg"))
    assert len(svg_files) >= len(EXPECTED_ICONS)
    for svg_path in svg_files:
        raw = svg_path.read_text(encoding="utf-8")
        root = ET.fromstring(raw)
        local_tag = root.tag.split("}")[-1]
        assert local_tag == "svg", f"{svg_path.name} root element must be <svg>"
        assert root.attrib.get("viewBox") == "0 0 24 24", f"{svg_path.name} must have viewBox='0 0 24 24'"
        assert root.attrib.get("stroke") == "currentColor", f"{svg_path.name} must have stroke='currentColor'"
        assert root.attrib.get("fill") == "none", f"{svg_path.name} must have fill='none'"
        assert root.attrib.get("stroke-width") == "1.75", f"{svg_path.name} must have stroke-width='1.75'"

        for elem in root.iter():
            tag_name = elem.tag.split("}")[-1].lower()
            assert tag_name != "script", f"{svg_path.name} must not contain <script>"
            for attr_name in elem.attrib:
                assert not attr_name.lower().startswith("on"), (
                    f"{svg_path.name} must not contain event attribute '{attr_name}'"
                )


def test_index_html_references_only_styles_and_app_module() -> None:
    index_path = UI_ROOT / "index.html"
    inspector = _IndexHtmlInspector()
    inspector.feed(index_path.read_text(encoding="utf-8"))

    assert inspector.style_tags == 0, "index.html must not contain <style> elements"
    assert not inspector.forbidden_attrs, f"Forbidden attributes in index.html: {inspector.forbidden_attrs}"

    marks = [link for link in inspector.links if link.get("rel") == "icon"]
    assert [link.get("href") for link in marks] == ["/ui/agi-maestro.svg"]  # the tab's icon, which the tray shares
    assert (UI_ROOT / "agi-maestro.svg").is_file()
    sheets = [link for link in inspector.links if link not in marks]
    assert sheets, "index.html must link stylesheets"
    for link in sheets:
        assert link.get("rel") == "stylesheet", f"Unexpected <link> in index.html: {link}"
        href = link.get("href") or ""
        rel_target = _strip_ui_prefix(href)
        assert rel_target.startswith("styles/") and rel_target.endswith(".css"), (
            f"index.html <link> must reference styles/*.css, got '{href}'"
        )
        assert (UI_ROOT / rel_target).is_file(), f"Missing stylesheet referenced by index.html: {rel_target}"

    assert len(inspector.scripts) == 1, f"index.html must have exactly one <script>, got {len(inspector.scripts)}"
    script = inspector.scripts[0]
    assert script.get("type") == "module", "index.html <script> must have type='module'"
    src = script.get("src") or ""
    assert _strip_ui_prefix(src) == "app.js", f"index.html <script> must reference app.js, got '{src}'"
    assert not (script.get("_inline_body") or "").strip(), "index.html <script> must have no inline content"


def test_status_model_keys_match_status_document_fixture() -> None:
    model_source = (UI_ROOT / "status-model.js").read_text(encoding="utf-8")
    sections = _parse_status_keys(model_source)

    section_targets: dict[str, dict[str, Any]] = {
        "root": STATUS_DOCUMENT_FIXTURE,
        "engine": STATUS_DOCUMENT_FIXTURE["engine"],
        "engineCounts": STATUS_DOCUMENT_FIXTURE["engine"]["counts"],
        "runningJob": STATUS_DOCUMENT_FIXTURE["engine"]["running_jobs"][0],
        "engineAutostart": STATUS_DOCUMENT_FIXTURE["engine"]["autostart"],
        "maintenanceRun": STATUS_DOCUMENT_FIXTURE["engine"]["maintenance_runs"][0],
        "project": STATUS_DOCUMENT_FIXTURE["projects"][0],
        "qualityMetrics": STATUS_DOCUMENT_FIXTURE["quality_metrics"],
        "qualityHistoryRow": STATUS_DOCUMENT_FIXTURE["quality_metrics"]["history"][0],
    }
    assert set(sections.keys()) == set(section_targets.keys())
    for section_name, mapping in sections.items():
        assert mapping, f"STATUS_KEYS.{section_name} must not be empty"
        target = section_targets[section_name]
        for prop_name, wire_key in mapping.items():
            assert wire_key in target, (
                f"STATUS_KEYS.{section_name}.{prop_name} references '{wire_key}', "
                f"which is absent from the GET /api/v1/status fixture"
            )

    # Every STATUS_KEYS.<section>.<prop> lookup in status-model.js must name a real entry.
    for match in re.finditer(r"\bSTATUS_KEYS\.(\w+)\.(\w+)\b", model_source):
        sec_name, prop_name = match.group(1), match.group(2)
        assert sec_name in sections and prop_name in sections[sec_name], (
            f"Unknown STATUS_KEYS reference: STATUS_KEYS.{sec_name}.{prop_name}"
        )

    overview_source = (UI_ROOT / "screens" / "overview.js").read_text(encoding="utf-8")
    shell_source = (UI_ROOT / "screens" / "shell.js").read_text(encoding="utf-8")
    assert 'from "../status-model.js"' in overview_source
    assert 'from "../status-model.js"' in shell_source
    assert "pending_decisions" not in shell_source
    assert "disk.ok" not in overview_source


def test_turkish_catalog_terminology_and_natural_phrasing() -> None:
    tr = _read_catalog("tr")

    # "Engine" is a product name and must never be translated as "Motor" in Turkish.
    motor_hits = [k for k, v in tr.items() if "motor" in v.lower()]
    assert not motor_hits, f"'Engine' was translated as 'Motor' in tr.json keys: {motor_hits}"

    for key in ("nav.engine", "nav.engineHealthy", "overview.engineSection"):
        assert "Engine" in tr[key], f"tr.json['{key}'] must keep 'Engine' untranslated: {tr[key]!r}"

    assert tr["duration.hours"] == "{count}sa", (
        f"Turkish hour abbreviation must be 'sa', got {tr['duration.hours']!r}"
    )
    assert "{time}" in tr["signin.lockedBanner"]
    assert "{time} saatine kadar" not in tr["signin.lockedBanner"]


def test_advisor_panel_defaults_and_single_placeholder() -> None:
    shell_source = (UI_ROOT / "screens" / "shell.js").read_text(encoding="utf-8")
    panel_source = (UI_ROOT / "components" / "advisor-panel.js").read_text(encoding="utf-8")
    tr = _read_catalog("tr")
    en = _read_catalog("en")

    assert re.search(r"\bWIDE_BREAKPOINT\s*=\s*1280\b", shell_source), (
        "shell.js must define WIDE_BREAKPOINT = 1280"
    )
    assert re.search(r">\s*WIDE_BREAKPOINT\b", shell_source), (
        "shell.js must default advisor panel open when viewport width > WIDE_BREAKPOINT"
    )
    assert "onWindowResize" in shell_source and "resolveAdvisorOpen" in shell_source
    assert 'from "../components/advisor-panel.js"' in shell_source
    assert "renderAdvisorPanel(" in shell_source

    # Keep the composer placeholder and empty state in the advisor panel; no legacy disabledReason key.
    assert 'advisorInput.placeholder = t("advisor.placeholder")' in panel_source
    assert 't("advisor.emptyTitle")' in panel_source
    assert "advisor.disabledReason" not in shell_source
    assert "advisor.disabledReason" not in panel_source
    assert "agm-advisor-disabled-reason" not in shell_source
    assert "agm-advisor-disabled-reason" not in panel_source
    assert "advisor.disabledReason" not in tr
    assert "advisor.disabledReason" not in en


def test_css_never_removes_focus_outline() -> None:
    for css_path in sorted((UI_ROOT / "styles").glob("*.css")):
        text = css_path.read_text(encoding="utf-8")
        assert not _OUTLINE_NONE_RE.search(text), (
            f"Focus outline must never be removed (found outline: none/0 in {css_path.name})"
        )


def test_screen_model_keys_match_gui_fixtures() -> None:
    projects_fx = _load_gui_fixture("projects.json")
    _verify_model_keys(
        "projects.js",
        "PROJECTS_KEYS",
        {
            "root": projects_fx,
            "project": projects_fx["projects"][0],
            "approval": projects_fx["projects"][0]["repo_rubric"],
        },
    )

    runs_fx = _load_gui_fixture("runs.json")
    _verify_model_keys(
        "projects.js",
        "RUNS_KEYS",
        {
            "root": runs_fx,
            "run": runs_fx["runs"][0],
        },
    )

    context_fx = _load_gui_fixture("context.json")
    _verify_model_keys(
        "projects.js",
        "CONTEXT_KEYS",
        {
            "root": context_fx,
            "entry": context_fx["contexts"][0],
            "specCommon": context_fx["contexts"][0]["spec"],
            "specImage": context_fx["contexts"][0]["spec"],
            "specCompose": context_fx["contexts"][1]["spec"],
            "readiness": context_fx["contexts"][0]["spec"]["readiness"],
            "caps": context_fx["contexts"][0]["spec"]["caps"],
            "compose": context_fx["contexts"][1]["spec"]["compose"],
        },
    )

    benchmarks_fx = _load_gui_fixture("benchmarks.json")
    bench_proj = benchmarks_fx["projects"][0]
    _verify_model_keys(
        "projects.js",
        "BENCHMARKS_KEYS",
        {
            "root": benchmarks_fx,
            "project": bench_proj,
            "benchmark": bench_proj["benchmarks"][0],
            "budget": bench_proj["benchmarks"][0]["budget"],
            "uiFlow": bench_proj["ui_flows"][0],
            "refused": bench_proj["refused"][0],
            "measurement": bench_proj["measurements"][0],
        },
    )

    learning_fx = _load_gui_fixture("learning-rules.json")
    _verify_model_keys(
        "projects.js",
        "LEARNING_KEYS",
        {
            "root": learning_fx,
            "autoSuppress": learning_fx["auto_suppress"],
            "rule": learning_fx["rules"][0],
            "tombstone": learning_fx["tombstones"][0],
            "routing": learning_fx["routing"],
            "routingPair": learning_fx["routing"]["pairs"][0],
        },
    )

    discovered_fx = _load_gui_fixture("discovered-projects.json")
    _verify_model_keys(
        "projects.js",
        "DISCOVERED_PROJECTS_KEYS",
        {
            "root": discovered_fx,
            "project": discovered_fx["projects"][0],
        },
    )

    project_settings_fx = _load_gui_fixture("project-settings.json")
    _verify_model_keys(
        "projects.js",
        "PROJECT_SETTINGS_KEYS",
        {
            "root": project_settings_fx,
        },
    )

    run_fx = _load_gui_fixture("run.json")
    _verify_model_keys("run.js", "RUN_KEYS", {"root": run_fx})

    findings_fx = _load_gui_fixture("findings.json")
    _verify_model_keys(
        "run.js",
        "FINDINGS_KEYS",
        {
            "root": findings_fx,
            "finding": findings_fx["findings"][0],
            "learnedRank": findings_fx["findings"][0]["learned_rank"],
            "runtimeSeen": findings_fx["findings"][0]["runtime_seen"],
        },
    )

    finding_fx = _load_gui_fixture("finding.json")
    _verify_model_keys(
        "finding-detail.js",
        "FINDING_DETAIL_KEYS",
        {
            "root": finding_fx,
            "filePointer": finding_fx["file_pointer"],
            "evidenceSources": finding_fx["evidence_sources"],
            "decision": finding_fx["decisions"][0],
            "merges": finding_fx["merges"],
            "mergeSource": finding_fx["merges"]["from"][0],
            "repair": finding_fx["repairs"][0],
            "repairAttempt": finding_fx["repairs"][0]["attempts"][0],
            "repairReview": finding_fx["repairs"][0]["review"],
            "repairExecution": finding_fx["repairs"][0]["execution"],
            "recheck": finding_fx["rechecks"][0],
            "runtimeSeen": finding_fx["runtime_seen"],
            "runtimeWatch": finding_fx["runtime_watch"],
            "learnedRank": finding_fx["learned_rank"],
        },
    )

    jobs_fx = _load_gui_fixture("jobs.json")
    _verify_model_keys(
        "jobs.js",
        "JOBS_KEYS",
        {
            "root": jobs_fx,
            "job": jobs_fx["jobs"][0],
        },
    )

    job_fx = _load_gui_fixture("job.json")
    _verify_model_keys(
        "jobs.js",
        "JOB_DETAIL_KEYS",
        {
            "root": job_fx,
            "budget": job_fx["budget"],
            "budgetPool": job_fx["budget"]["pools"][0],
            "budgetLimits": job_fx["budget"]["pools"][0]["limits"],
        },
    )

    _verify_model_keys(
        "job-detail.js",
        "JOB_DETAIL_PAGE_KEYS",
        {
            "root": job_fx,
            "step": job_fx["steps"][0],
            "budget": job_fx["budget"],
            "budgetPool": job_fx["budget"]["pools"][0],
            "budgetLimits": job_fx["budget"]["pools"][0]["limits"],
        },
    )

    execution_job_fx = _load_gui_fixture("execution-job.json")
    _verify_model_keys(
        "job-detail.js",
        "EXECUTION_RESULT_KEYS",
        {
            "payload": execution_job_fx["payload"],
            "result": execution_job_fx["result"],
        },
    )

    schedules_fx = _load_gui_fixture("schedules.json")
    _verify_model_keys(
        "jobs.js",
        "SCHEDULES_KEYS",
        {
            "root": schedules_fx,
            "schedule": schedules_fx["schedules"][0],
        },
    )

    models_fx = _load_gui_fixture("models.json")
    _verify_model_keys(
        "models.js",
        "MODELS_KEYS",
        {
            "root": models_fx,
            "proposal": models_fx["proposal"],
            "proposalChange": models_fx["proposal"]["changes"][0],
            "historyEntry": models_fx["history"][0],
            "autoApprove": models_fx["auto_approve"],
            "routingTable": models_fx["routing_table"],
            "tableHealth": models_fx["table_health"],
            "healthTier": models_fx["table_health"]["tiers"][0],
            "healthCandidate": models_fx["table_health"]["tiers"][0]["candidates"][0],
            "catalog": models_fx["catalog"],
            "catalogModel": models_fx["catalog"]["models"][0],
            "probe": models_fx["catalog"]["models"][0]["probe"],
            "measurement": next(iter(models_fx["measurements"].values())),
            "dispatchBackend": models_fx["dispatch_backends"][0],
            "routingCandidates": models_fx["routing_candidates"],
            "routingCandidate": models_fx["routing_candidates"]["candidates"][0],
        },
    )

    agents_fx = _load_gui_fixture("agents.json")
    _verify_model_keys(
        "models.js",
        "AGENTS_KEYS",
        {
            "root": agents_fx,
            "snapshot": agents_fx["snapshot"],
            "host": agents_fx["snapshot"]["host"],
            "backend": agents_fx["snapshot"]["backends"][0],
            "model": agents_fx["snapshot"]["models"][0],
            "quota": agents_fx["snapshot"]["quota"][0],
            "eligibility": agents_fx["snapshot"]["eligibility"][0],
            "advisor": agents_fx["advisor"],
            "advisorQuota": agents_fx["advisor"]["quota"][0],
        },
    )

    usage_fx = _load_gui_fixture("usage.json")
    _verify_model_keys(
        "usage.js",
        "USAGE_KEYS",
        {
            "root": usage_fx,
            "period": usage_fx["period"],
            "totals": usage_fx["totals"],
            "group": usage_fx["groups"][0],
            "quota": usage_fx["quota"],
            "quotaWindow": usage_fx["quota"]["windows"][0],
            "forecast": usage_fx["quota"]["windows"][0]["forecast"],
            "reserve": usage_fx["quota"]["windows"][0]["reserve"],
            "capacity": usage_fx["quota"]["windows"][0]["capacity"],
            "retention": usage_fx["retention"],
        },
    )

    tools_fx = _load_gui_fixture("tools.json")
    playwright_tool = next(t for t in tools_fx["tools"] if t.get("assets"))
    _verify_model_keys(
        "engine.js",
        "TOOLS_KEYS",
        {
            "root": tools_fx,
            "runtime": tools_fx["runtime"],
            "tool": playwright_tool,
            "asset": playwright_tool["assets"][0],
        },
    )

    settings_fx = _load_gui_fixture("settings.json")
    bounded_setting = next(s for s in settings_fx["settings"] if "minimum" in s and "maximum" in s)
    choice_setting = next(s for s in settings_fx["settings"] if "choices" in s)
    _verify_model_keys(
        "settings.js",
        "SETTINGS_KEYS",
        {
            "root": settings_fx,
            "setting": settings_fx["settings"][0],
            "settingBounds": bounded_setting,
            "settingChoices": choice_setting,
        },
    )

    advisor_state_fx = _load_gui_fixture("advisor-state.json")
    _verify_model_keys(
        "advisor.js",
        "ADVISOR_STATE_KEYS",
        {
            "root": advisor_state_fx,
        },
    )

    advisor_conv_fx = _load_gui_fixture("advisor-conversation.json")
    _verify_model_keys(
        "advisor.js",
        "ADVISOR_CONVERSATION_KEYS",
        {
            "conversation": advisor_conv_fx,
            "turn": advisor_conv_fx["turns"][0],
            "toolCall": advisor_conv_fx["turns"][0]["tool_calls"][0],
            "screen": advisor_conv_fx["turns"][0]["screen"],
        },
    )

    decision_preview_fx = _load_gui_fixture("decision-preview.json")
    _verify_model_keys(
        "decisions.js",
        "DECISION_PREVIEW_KEYS",
        {
            "root": decision_preview_fx,
            "item": decision_preview_fx["items"][0],
        },
    )

    advisor_proposals_fx = _load_gui_fixture("advisor-proposals.json")
    _verify_model_keys(
        "decisions.js",
        "ADVISOR_PROPOSALS_KEYS",
        {
            "root": advisor_proposals_fx,
            "proposal": advisor_proposals_fx["proposals"][0],
        },
    )

    alerts_fx = _load_gui_fixture("alerts.json")
    _verify_model_keys(
        "alerts.js",
        "ALERTS_KEYS",
        {
            "root": alerts_fx,
            "counts": alerts_fx["counts"],
            "alert": alerts_fx["alerts"][0],
            "subject": alerts_fx["alerts"][0]["subject"],
            "remedy": alerts_fx["alerts"][0]["remedy"],
        },
    )

    decision_dialog_src = (UI_ROOT / "components" / "decision-dialog.js").read_text(encoding="utf-8")
    assert 'from "../models/decisions.js"' in decision_dialog_src, (
        "components/decision-dialog.js must import its view model from ../models/decisions.js"
    )

    advisor_panel_src = (UI_ROOT / "components" / "advisor-panel.js").read_text(encoding="utf-8")
    assert 'from "../models/advisor.js"' in advisor_panel_src, (
        "components/advisor-panel.js must import its view model from ../models/advisor.js"
    )
    assert 'from "../models/decisions.js"' in advisor_panel_src, (
        "components/advisor-panel.js must import proposal models from ../models/decisions.js"
    )

    # Every screen imports its dedicated model module.
    screen_to_model = {
        "alerts.js": "../models/alerts.js",
        "projects.js": "../models/projects.js",
        "project-detail.js": "../models/projects.js",
        "run-detail.js": "../models/run.js",
        "findings.js": "../models/findings.js",
        "finding-detail.js": "../models/finding-detail.js",
        "jobs.js": "../models/jobs.js",
        "job-detail.js": "../models/job-detail.js",
        "models.js": "../models/models.js",
        "usage.js": "../models/usage.js",
        "engine.js": "../models/engine.js",
        "settings.js": "../models/settings.js",
    }
    for screen_file, model_spec in screen_to_model.items():
        screen_src = (UI_ROOT / "screens" / screen_file).read_text(encoding="utf-8")
        assert f'from "{model_spec}"' in screen_src, (
            f"screens/{screen_file} must import its view model from {model_spec}"
        )


def test_markdown_renderer_chart_and_wide_layouts() -> None:
    md_src = (UI_ROOT / "components" / "markdown.js").read_text(encoding="utf-8")
    assert 'createElement("a")' not in md_src and "createElement('a')" not in md_src, (
        "Markdown renderer must render links as plain text, never as <a> elements"
    )
    assert 'createElement("img")' not in md_src and "createElement('img')" not in md_src, (
        "Markdown renderer must never create <img> elements"
    )

    svg_src = (UI_ROOT / "components" / "svg.js").read_text(encoding="utf-8")
    assert 'export const SVG_NS = "http://www.w3.org/2000/svg";' in svg_src

    icon_src = (UI_ROOT / "components" / "icon.js").read_text(encoding="utf-8")
    assert 'from "./svg.js"' in icon_src
    assert "ensureSvgNamespace" not in icon_src
    assert "cachedSvgNamespace" not in icon_src

    chart_src = (UI_ROOT / "components" / "bar-chart.js").read_text(encoding="utf-8")
    assert 'from "./svg.js"' in chart_src
    assert 'createElementNS(SVG_NS, "rect")' in chart_src
    assert '.setAttribute("width"' in chart_src

    run_src = (UI_ROOT / "screens" / "run-detail.js").read_text(encoding="utf-8")
    assert "getReportSarifBlob" in run_src
    assert "URL.createObjectURL" in run_src

    live_src = (UI_ROOT / "components" / "live-refresh.js").read_text(encoding="utf-8")
    assert "visibilitychange" in live_src
    assert "stopTimer" in live_src
    assert "onConnectionChange" in live_src

    layout_css = (UI_ROOT / "styles" / "layout.css").read_text(encoding="utf-8")
    assert "container-type: inline-size;" in layout_css
    assert "@container (min-width: 1100px)" in layout_css
    assert ".agm-two-col" in layout_css
    assert "@media (min-width: 1281px)" not in layout_css


def test_part3c_screens_settings_catalog_and_links() -> None:
    from agi_maestro import gui_settings

    tr = _read_catalog("tr")
    en = _read_catalog("en")
    for spec in gui_settings.SETTINGS_ALLOW_LIST:
        catalog_key = f"settings.key.{spec.key}"
        assert catalog_key in tr and tr[catalog_key].strip(), f"Missing Turkish label for {spec.key}"
        assert catalog_key in en and en[catalog_key].strip(), f"Missing English label for {spec.key}"

    findings_model = (UI_ROOT / "models" / "findings.js").read_text(encoding="utf-8")
    run_detail_src = (UI_ROOT / "screens" / "run-detail.js").read_text(encoding="utf-8")
    assert "/ui/findings/" in findings_model
    assert "/ui/findings/" in run_detail_src

    jobs_src = (UI_ROOT / "screens" / "jobs.js").read_text(encoding="utf-8")
    assert "/ui/jobs/" in jobs_src

    job_detail_src = (UI_ROOT / "screens" / "job-detail.js").read_text(encoding="utf-8")
    assert "agm-log-box" in job_detail_src
    assert "scrollTop = logBox.scrollHeight" in job_detail_src
    assert "isJobRunning" in job_detail_src

    engine_src = (UI_ROOT / "screens" / "engine.js").read_text(encoding="utf-8")
    assert "formatShortImagePin" in engine_src
    assert "span.title = row.image" in engine_src

    settings_src = (UI_ROOT / "screens" / "settings.js").read_text(encoding="utf-8")
    assert "hasTranslation" in settings_src
    assert "agm-table-row--modified" in settings_src
    assert "agm.advisor.open" in settings_src

    shell_src = (UI_ROOT / "screens" / "shell.js").read_text(encoding="utf-8")
    for fn_name in ("renderFindingDetail", "renderJobDetail", "renderEngine", "renderSettings"):
        assert fn_name in shell_src, f"shell.js must wire {fn_name}"


def test_part4b_advisor_panel_contract_and_catalogs() -> None:
    api_src = (UI_ROOT / "api.js").read_text(encoding="utf-8")
    for endpoint in (
        "/ui/api/advisor/state",
        "/ui/api/advisor/conversations",
        "/rename",
        "/delete",
        "/turns",
        "/stream",
        "/stop",
    ):
        assert endpoint in api_src, f"api.js must cover advisor endpoint fragment '{endpoint}'"
    assert "new EventSource" not in api_src

    panel_src = (UI_ROOT / "components" / "advisor-panel.js").read_text(encoding="utf-8")
    assert "new EventSource" not in panel_src
    for required in (
        "renderMarkdown",
        "dialog(",
        'aria-live", "polite"',
        "ADVISOR_MAX_MESSAGE_LENGTH",
        "ADVISOR_DEFAULT_COMMAND",
        "createLiveRefresh",
        "openAdvisorTurnStream",
        "stopAdvisorTurn",
        "buildScreenContext",
        "toolLabelKey",
        "advisor.suggestion1",
        "advisor.suggestion2",
        "advisor.suggestion3",
        "handleStreamDrop",
        "resetTurnForStream",
        "panelSupported",
        "advisor_backend_unsupported",
        "advisor.errorNoAdvisor",
        "advisor.createFailed",
        "advisor.statusRunning",
        "advisor.unsupportedTitle",
        "advisor.unsupportedBody",
        "advisor.unsupportedReason",
        "COUNTER_WARNING_THRESHOLD",
    ):
        assert required in panel_src, f"components/advisor-panel.js missing '{required}'"
    assert "extractConfigureCommand" not in panel_src, (
        "components/advisor-panel.js must not keep dead extractConfigureCommand helper"
    )
    assert "7600" not in panel_src, (
        "components/advisor-panel.js must derive counter warning threshold instead of hardcoding 7600"
    )

    advisor_state_fx = _load_gui_fixture("advisor-state.json")
    assert isinstance(advisor_state_fx.get("panel_supported"), bool), (
        "advisor-state.json fixture must include boolean 'panel_supported'"
    )

    model_src = (UI_ROOT / "models" / "advisor.js").read_text(encoding="utf-8")
    assert 'ADVISOR_DEFAULT_COMMAND = "agimaestro advisor set"' in model_src
    assert 'DEFAULT_CONVERSATION_TITLE = "New conversation"' in model_src
    assert 'panelSupported: "panel_supported"' in model_src

    design_doc = (REPO_ROOT / "docs" / "gui-design.md").read_text(encoding="utf-8")
    assert "panel_supported" in design_doc
    assert "advisor_backend_unsupported" in design_doc
    assert "replays the turn from its" in design_doc

    tool_block = re.search(
        r"export\s+const\s+ADVISOR_TOOL_LABEL_KEYS\s*=\s*Object\.freeze\(\{(.*?)\r?\n\}\);",
        model_src,
        re.DOTALL,
    )
    assert tool_block is not None, "ADVISOR_TOOL_LABEL_KEYS declaration not found in models/advisor.js"
    tool_map = {m.group(1): m.group(3) for m in _JS_STRING_PROP_RE.finditer(tool_block.group(1))}
    assert "agimaestro_list_findings" in tool_map
    assert "agimaestro_get_status" in tool_map

    tr = _read_catalog("tr")
    en = _read_catalog("en")
    for tool_name, catalog_key in tool_map.items():
        assert catalog_key in tr and tr[catalog_key].strip(), (
            f"Missing Turkish tool chip label for {tool_name} ({catalog_key})"
        )
        assert catalog_key in en and en[catalog_key].strip(), (
            f"Missing English tool chip label for {tool_name} ({catalog_key})"
        )

    shell_src = (UI_ROOT / "screens" / "shell.js").read_text(encoding="utf-8")
    for hook in ("renderAdvisorPanel", "advisorPanel.setRoute", "advisorPanel.refresh", "advisorPanel.destroy"):
        assert hook in shell_src, f"shell.js must wire {hook}"


def test_part5a_decisions_proposals_and_turn_errors() -> None:
    api_src = (UI_ROOT / "api.js").read_text(encoding="utf-8")
    for endpoint in (
        "/ui/api/decisions/preview",
        "/ui/api/decisions/commit",
        "/ui/api/advisor/proposals",
        "/dismiss",
    ):
        assert endpoint in api_src, f"api.js must cover decision/proposal endpoint '{endpoint}'"
    assert "password_required" in api_src, (
        "api.js must not treat 401 password_required as a session-ended event"
    )

    dialog_src = (UI_ROOT / "components" / "decision-dialog.js").read_text(encoding="utf-8")
    for required in (
        "previewDecision",
        "commitDecision",
        'type = "password"',
        'autocomplete = "current-password"',
        "state_changed",
        "wrong_password",
        "locked",
        "password_required",
        "invalid",
        "decisions.criticalPasswordNote",
        "clearPasswordElement",
        "dialog(",
    ):
        assert required in dialog_src, f"components/decision-dialog.js missing '{required}'"

    run_src = (UI_ROOT / "screens" / "run-detail.js").read_text(encoding="utf-8")
    for required in (
        "openDecisionDialog",
        "agm-decision-bar",
        'type = "checkbox"',
        '"APPLY"',
        '"DEFER"',
        '"DISMISS"',
        '"SKIP"',
    ):
        assert required in run_src, f"screens/run-detail.js missing '{required}'"

    finding_src = (UI_ROOT / "screens" / "finding-detail.js").read_text(encoding="utf-8")
    for required in (
        "openDecisionDialog",
        "FINDINGS_DECIDE",
        "FINDINGS_UNMERGE",
        "findingDetail.unmerge",
        "findingDetail.channelGui",
        '"APPLY"',
        '"DEFER"',
        '"DISMISS"',
        '"SKIP"',
    ):
        assert required in finding_src, f"screens/finding-detail.js missing '{required}'"

    project_src = (UI_ROOT / "screens" / "project-detail.js").read_text(encoding="utf-8")
    for required in (
        "openDecisionDialog",
        "LEARNING_UNDO",
        "projectDetail.learningUndo",
    ):
        assert required in project_src, f"screens/project-detail.js missing '{required}'"

    panel_src = (UI_ROOT / "components" / "advisor-panel.js").read_text(encoding="utf-8")
    for required in (
        "getAdvisorProposals",
        "dismissAdvisorProposal",
        "openDecisionDialog",
        "PROPOSAL_POLL_MS",
        "PROPOSAL_PREVIEW_LIMIT",
        "turnErrorCodeKey",
        "setOpen(",
        "agm-proposal-card",
        "agm-api-detail",
    ):
        assert required in panel_src, f"components/advisor-panel.js missing '{required}'"

    shell_src = (UI_ROOT / "screens" / "shell.js").read_text(encoding="utf-8")
    assert "advisorPanel.setOpen" in shell_src, "shell.js must notify advisorPanel.setOpen"
    assert "onDecisionCommitted" in shell_src, "shell.js must wire onDecisionCommitted"

    advisor_model_src = (UI_ROOT / "models" / "advisor.js").read_text(encoding="utf-8")
    err_block = re.search(
        r"export\s+const\s+ADVISOR_TURN_ERROR_CODE_KEYS\s*=\s*Object\.freeze\(\{(.*?)\r?\n\}\);",
        advisor_model_src,
        re.DOTALL,
    )
    assert err_block is not None, "ADVISOR_TURN_ERROR_CODE_KEYS not found in models/advisor.js"
    err_map = {m.group(1): m.group(3) for m in _JS_STRING_PROP_RE.finditer(err_block.group(1))}
    assert set(err_map.keys()) == {"stopped", "timeout", "cli_missing", "budget", "failed"}

    decisions_model_src = (UI_ROOT / "models" / "decisions.js").read_text(encoding="utf-8")
    assert "PROPOSAL_POLL_MS = 10000" in decisions_model_src
    assert "PROPOSAL_PREVIEW_LIMIT = 5" in decisions_model_src
    assert "DISMISS_NOTE_MIN_LENGTH = 3" in decisions_model_src
    assert "DISMISS_NOTE_MAX_LENGTH = 500" in decisions_model_src

    tr = _read_catalog("tr")
    en = _read_catalog("en")
    for code, catalog_key in err_map.items():
        assert catalog_key in tr and tr[catalog_key].strip(), f"Missing tr key for turn error {code}"
        assert catalog_key in en and en[catalog_key].strip(), f"Missing en key for turn error {code}"

    assert tr["decisions.criticalPasswordNote"] == "Bu kritik bir karar; GUI parolanız gerekiyor."
    assert tr["findingDetail.unmerge"] == "Birleştirmeyi geri al"
    assert tr["projectDetail.learningUndo"] == "Geri al"
    assert tr["decisions.proposalConfirm"] == "Onayla"
    assert tr["decisions.proposalDismiss"] == "Reddet"
    assert tr["decisions.proposalMoreItems"] == "+{count} daha"
    assert tr["decisions.actionApply"] == "{count} bulguyu uygula"
    assert "advisor.tool.agimaestro_propose_decision" in tr
    assert "advisor.tool.agimaestro_propose_decision" in en

    design_doc = (REPO_ROOT / "docs" / "gui-design.md").read_text(encoding="utf-8")
    assert "decision-dialog.js" in design_doc
    assert "/ui/api/decisions/preview" in design_doc
    assert "/ui/api/advisor/proposals" in design_doc
    assert "error_code" in design_doc

    # Fix round: client-built dialog title + muted run_id (never server's preview.title),
    # invalid preview/commit items, finding decision channel badge, and review fixes.
    assert "preview.title" not in dialog_src, (
        "components/decision-dialog.js must build the title on the client and never show server preview.title"
    )
    assert "preview.title" not in panel_src, (
        "components/advisor-panel.js must never show server preview.title"
    )
    assert "formatDecisionTitle" in dialog_src
    assert "formatDecisionTitle" in panel_src
    assert "setSubtitle" in dialog_src
    base_dialog_src = (UI_ROOT / "components" / "dialog.js").read_text(encoding="utf-8")
    assert "setSubtitle" in base_dialog_src
    assert "agm-dialog-subtitle" in base_dialog_src

    assert "mapDecisionInvalidItems" in decisions_model_src
    assert "mapDecisionInvalidItems" in dialog_src
    assert "renderInvalidItemsState" in dialog_src
    assert "decisions.invalidItemMessage" in dialog_src
    assert "decisions.wrongPasswordGeneric" in dialog_src
    assert "decisions.previewExpiresAt" in dialog_src
    assert "agm-decision-expiry" in dialog_src
    assert "Number(error.data && error.data.attempts_left)" not in dialog_src

    assert tr["decisions.titleApply"] == "{count} bulgu için karar: Uygula"
    assert tr["decisions.titleDefer"] == "{count} bulguyu ertele"
    assert tr["decisions.family.findingsUnmerge"] == "Birleştirmeyi geri al"
    assert tr["decisions.family.learningUndo"] == "Öğrenme kuralını geri al"
    assert tr["decisions.invalidItemMessage"] == "Bu bulgu için bu karar verilemez"
    assert tr["decisions.wrongPasswordGeneric"] == "Parola yanlış."
    assert tr["decisions.previewExpiresAt"] == "Bu önizlemenin son geçerlilik saati: {time}"

    finding_fx = _load_gui_fixture("finding.json")
    assert finding_fx["decisions"], "finding.json fixture must include decisions"
    for decision_row in finding_fx["decisions"]:
        assert "channel" in decision_row, "Every decision in finding.json must include 'channel'"
    finding_model_src = (UI_ROOT / "models" / "finding-detail.js").read_text(encoding="utf-8")
    assert 'channel: "channel"' in finding_model_src
    assert "channelLabel(item.channel)" in finding_src
    assert "channelUnknown" not in finding_src
    assert tr["findingDetail.channelTerminal"] == "Terminal"
    assert tr["findingDetail.channelChat"] == "Sohbet"
    assert tr["findingDetail.channelAdvisor"] == "Danışman"
    assert tr["findingDetail.channelGui"] == "GUI"
    assert tr["findingDetail.channelPolicy"] == "Politika"

    empty_conv_branch = re.search(
        r"if\s*\(turns\.length\s*===\s*0\)\s*\{(.*?)\breturn;\s*\}",
        panel_src,
        re.DOTALL,
    )
    assert empty_conv_branch is not None
    assert "setUnreadPillVisible(false)" in empty_conv_branch.group(1)
    assert re.search(
        r"else\s*\{[^}]*\}\s*setUnreadPillVisible\(false\);",
        empty_conv_branch.group(1),
        re.DOTALL,
    ), "advisor-panel.js must hide the unread pill in empty conversations with proposals too"


def test_part5b_execution_authorize_and_resume() -> None:
    decisions_model_src = (UI_ROOT / "models" / "decisions.js").read_text(encoding="utf-8")
    for required in (
        'EXECUTION_AUTHORIZE: "execution.authorize"',
        'EXECUTION_RESUME: "execution.resume"',
        '"execution.authorize": "decisions.family.executionAuthorize"',
        '"execution.resume": "decisions.family.executionResume"',
        "export function buildExecutionAuthorizePayload(",
        "export function buildExecutionResumePayload(",
        "export function extractDecisionNextStep(",
        "project_key:",
        "run_id:",
        "exec_id:",
        "next_step",
    ):
        assert required in decisions_model_src, f"models/decisions.js missing '{required}'"

    dialog_src = (UI_ROOT / "components" / "decision-dialog.js").read_text(encoding="utf-8")
    assert "preview.title" not in dialog_src, (
        "components/decision-dialog.js must never display server preview.title"
    )
    for required in (
        "DECISION_FAMILIES.EXECUTION_AUTHORIZE",
        "DECISION_FAMILIES.EXECUTION_RESUME",
        "decisions.titleExecutionAuthorizeOne",
        "decisions.titleExecutionAuthorize",
        "decisions.actionExecutionAuthorizeOne",
        "decisions.actionExecutionAuthorize",
        "decisions.actionExecutionAuthorizeGeneric",
        "decisions.actionExecutionResume",
        "decisions.warningsHeadingOne",
        "decisions.warningsHeading",
        "agm-decision-warnings",
        "extractDecisionNextStep",
        "payload.exec_id",
    ):
        assert required in dialog_src, f"components/decision-dialog.js missing '{required}'"

    warnings_pos = dialog_src.index("agm-decision-warnings")
    items_pos = dialog_src.index("renderPreviewItemsList(preview.items)")
    assert warnings_pos < items_pos, (
        "components/decision-dialog.js must render preview warnings above the preview items list"
    )

    run_model_src = (UI_ROOT / "models" / "run.js").read_text(encoding="utf-8")
    assert "export function countActiveApplyFindings(" in run_model_src

    run_src = (UI_ROOT / "screens" / "run-detail.js").read_text(encoding="utf-8")
    for required in (
        "countRunApplyFindings",
        "buildExecutionAuthorizePayload",
        "extractDecisionNextStep",
        "DECISION_FAMILIES.EXECUTION_AUTHORIZE",
        "runDetail.authorizeExecutionOne",
        "runDetail.authorizeExecution",
        "runDetail.executionAuthorizedTitle",
        "agm-next-step-callout",
        "agm-banner--success",
        "syncHeaderActions",
    ):
        assert required in run_src, f"screens/run-detail.js missing '{required}'"

    job_model_src = (UI_ROOT / "models" / "job-detail.js").read_text(encoding="utf-8")
    for required in (
        'EXECUTION_JOB_KIND = "execution"',
        "RESUMABLE_EXECUTION_STATES",
        "NEEDS_ATTENTION",
        "INTERRUPTED",
        "export function extractExecutionId(",
        "export function isResumableExecutionJob(",
    ):
        assert required in job_model_src, f"models/job-detail.js missing '{required}'"

    job_src = (UI_ROOT / "screens" / "job-detail.js").read_text(encoding="utf-8")
    for required in (
        "openDecisionDialog",
        "DECISION_FAMILIES.EXECUTION_RESUME",
        "buildExecutionResumePayload",
        "extractDecisionNextStep",
        "extractExecutionId",
        "isResumableExecutionJob",
        "jobDetail.resumeExecution",
        "jobDetail.executionResumedTitle",
        "agm-next-step-callout",
        "syncHeaderActions",
    ):
        assert required in job_src, f"screens/job-detail.js missing '{required}'"

    panel_src = (UI_ROOT / "components" / "advisor-panel.js").read_text(encoding="utf-8")
    assert "agm-proposal-warnings" in panel_src
    assert panel_src.index("agm-proposal-warnings") < panel_src.index("agm-proposal-items"), (
        "components/advisor-panel.js must render proposal preview warnings above preview items"
    )

    css_src = (UI_ROOT / "styles" / "components.css").read_text(encoding="utf-8")
    for selector in (
        ".agm-banner--success",
        ".agm-decision-warnings",
        ".agm-next-step-callout",
        ".agm-proposal-warnings",
    ):
        assert selector in css_src, f"styles/components.css missing '{selector}'"

    tr = _read_catalog("tr")
    en = _read_catalog("en")
    assert tr["runDetail.authorizeExecutionOne"] == "Düzeltmeye izin ver (1 bulgu)"
    assert tr["runDetail.authorizeExecution"] == "Düzeltmeye izin ver ({count} bulgu)"
    assert tr["jobDetail.resumeExecution"] == "Kalanına izin ver"
    assert tr["decisions.titleExecutionAuthorizeOne"] == "1 bulgu için düzeltme izni"
    assert tr["decisions.titleExecutionAuthorize"] == "{count} bulgu için düzeltme izni"
    assert tr["decisions.family.executionResume"] == "Yarım kalan düzeltmeyi sürdür"
    assert tr["decisions.family.executionAuthorize"].strip()
    assert en["decisions.family.executionAuthorize"].strip()
    assert en["decisions.family.executionResume"].strip()

    design_doc = (REPO_ROOT / "docs" / "gui-design.md").read_text(encoding="utf-8")
    for required in ("execution.authorize", "execution.resume", "next_step", "warning callout above"):
        assert required in design_doc, f"docs/gui-design.md missing '{required}'"


def test_part5c_project_settings_and_config_editing() -> None:
    settings_fx = _load_gui_fixture("settings.json")
    assert settings_fx["settings"], "settings.json fixture must include settings"
    for row in settings_fx["settings"]:
        assert isinstance(row.get("applies"), str) and row["applies"].strip(), (
            f"Setting {row.get('key')!r} in settings.json must include non-empty 'applies'"
        )
    assert any(row.get("applies") == "engine_restart" for row in settings_fx["settings"]), (
        "settings.json fixture must include at least one 'engine_restart' setting"
    )

    settings_model_src = (UI_ROOT / "models" / "settings.js").read_text(encoding="utf-8")
    for required in (
        'applies: "applies"',
        "SETTINGS_APPLIES",
        'ENGINE_RESTART: "engine_restart"',
        "export function settingAppliesCatalogKey(",
        "export function extractSettingChoices(",
        "export function parseSettingEditorValue(",
    ):
        assert required in settings_model_src, f"models/settings.js missing '{required}'"

    projects_model_src = (UI_ROOT / "models" / "projects.js").read_text(encoding="utf-8")
    for required in (
        "PROJECT_APPROVAL_MODES",
        "PROJECT_DELIVERY_MODES",
        "PROJECT_FIX_MODES",
        "PROJECT_ISOLATION_MODES",
        "PROJECT_TIMEOUT_MIN",
        "PROJECT_TIMEOUT_MAX",
        "export function formatCommandArgs(",
        "export function parseCommandArgs(",
        "export function createProjectSettingsDraft(",
        "export function computeProjectSettingsDiff(",
        "clear_test_command",
    ):
        assert required in projects_model_src, f"models/projects.js missing '{required}'"

    decisions_model_src = (UI_ROOT / "models" / "decisions.js").read_text(encoding="utf-8")
    for required in (
        'PROJECT_SETTINGS: "project.settings"',
        'CONFIG_SET: "config.set"',
        'CONFIG_RESET: "config.reset"',
        '"project.settings": "decisions.family.projectSettings"',
        '"config.set": "decisions.family.configSet"',
        '"config.reset": "decisions.family.configReset"',
        "export function buildProjectSettingsPayload(",
        "export function buildConfigSetPayload(",
        "export function buildConfigResetPayload(",
    ):
        assert required in decisions_model_src, f"models/decisions.js missing '{required}'"

    dialog_src = (UI_ROOT / "components" / "decision-dialog.js").read_text(encoding="utf-8")
    assert "preview.title" not in dialog_src
    for required in (
        "DECISION_FAMILIES.PROJECT_SETTINGS",
        "DECISION_FAMILIES.CONFIG_SET",
        "DECISION_FAMILIES.CONFIG_RESET",
        "decisions.titleProjectSettingsOne",
        "decisions.titleProjectSettings",
        "decisions.actionProjectSettings",
        "decisions.actionConfigSet",
        "decisions.actionConfigReset",
        "payload.project_key",
        "payload.key",
    ):
        assert required in dialog_src, f"components/decision-dialog.js missing '{required}'"

    project_src = (UI_ROOT / "screens" / "project-detail.js").read_text(encoding="utf-8")
    for required in (
        "DECISION_FAMILIES.PROJECT_SETTINGS",
        "buildProjectSettingsPayload",
        "computeProjectSettingsDiff",
        "createProjectSettingsDraft",
        "agm-project-settings-form",
        "projectDetail.settingsCriticalNote",
        "projectDetail.clearTestCommand",
        "projectDetail.settingsSave",
        '"role", "switch"',
        'type = "number"',
    ):
        assert required in project_src, f"screens/project-detail.js missing '{required}'"
    assert "projectDetail.settingsReadOnlyNote" not in project_src

    settings_src = (UI_ROOT / "screens" / "settings.js").read_text(encoding="utf-8")
    for required in (
        "openDecisionDialog",
        "DECISION_FAMILIES.CONFIG_SET",
        "DECISION_FAMILIES.CONFIG_RESET",
        "buildConfigSetPayload",
        "buildConfigResetPayload",
        "parseSettingEditorValue",
        "settingAppliesCatalogKey",
        "agm-setting-editor",
        "agm-setting-applies",
        "settings.criticalNoticeTitle",
        "settings.criticalNoticeBody",
        "settings.edit",
        "settings.save",
        "settings.resetToDefault",
        'row.source === "config"',
        "isRowExpanded",
        "renderExpandedRow",
        '"role", "switch"',
    ):
        assert required in settings_src, f"screens/settings.js missing '{required}'"
    assert "settings.readOnlyTitle" not in settings_src
    assert "settings.readOnlyBody" not in settings_src

    css_src = (UI_ROOT / "styles" / "components.css").read_text(encoding="utf-8")
    for selector in (
        ".agm-project-settings-form",
        ".agm-form-grid",
        ".agm-settings-command-row",
        ".agm-toggle-track",
        ".agm-setting-applies",
        ".agm-setting-editor",
    ):
        assert selector in css_src, f"styles/components.css missing '{selector}'"

    tr = _read_catalog("tr")
    en = _read_catalog("en")
    assert tr["projectDetail.settingsCriticalNote"] == (
        "Bu ayarlar kritik kararlardır; kaydetmek GUI parolanızı ister."
    )
    assert tr["projectDetail.settingsSave"] == "Kaydet"
    assert tr["settings.edit"] == "Düzenle"
    assert tr["settings.save"] == "Kaydet"
    assert tr["settings.resetToDefault"] == "Varsayılana dön"
    assert tr["settings.appliesEngineRestart"] == "Engine yeniden başlatılınca geçerli"

    for removed_key in (
        "projectDetail.settingsReadOnlyNote",
        "settings.readOnlyTitle",
        "settings.readOnlyBody",
    ):
        assert removed_key not in tr, f"Stale key still in tr.json: {removed_key}"
        assert removed_key not in en, f"Stale key still in en.json: {removed_key}"

    for key in (
        "decisions.family.projectSettings",
        "decisions.family.configSet",
        "decisions.family.configReset",
        "decisions.titleProjectSettingsOne",
        "decisions.titleProjectSettings",
        "decisions.actionProjectSettings",
        "decisions.actionConfigSet",
        "decisions.actionConfigReset",
        "settings.appliesEngineRestart",
        "settings.appliesImmediate",
    ):
        assert tr.get(key, "").strip(), f"Missing tr.json key '{key}'"
        assert en.get(key, "").strip(), f"Missing en.json key '{key}'"

    design_doc = (REPO_ROOT / "docs" / "gui-design.md").read_text(encoding="utf-8")
    for required in ("project.settings", "config.set", "config.reset", "engine_restart"):
        assert required in design_doc, f"docs/gui-design.md missing '{required}'"


def test_part5d_routing_rules_and_learning_decisions() -> None:
    part5d_families = (
        ("routing.proposal.approve", "decisions.family.routingProposalApprove"),
        ("routing.proposal.reject", "decisions.family.routingProposalReject"),
        ("routing.restore", "decisions.family.routingRestore"),
        ("routing.deactivate", "decisions.family.routingDeactivate"),
        ("routing.auto_approve", "decisions.family.routingAutoApprove"),
        ("rubrics.approve", "decisions.family.rubricsApprove"),
        ("rubrics.revoke", "decisions.family.rubricsRevoke"),
        ("suppressions.approve", "decisions.family.suppressionsApprove"),
        ("suppressions.revoke", "decisions.family.suppressionsRevoke"),
        ("learning.disable", "decisions.family.learningDisable"),
        ("learning.enable", "decisions.family.learningEnable"),
    )

    decisions_model_src = (UI_ROOT / "models" / "decisions.js").read_text(encoding="utf-8")
    for family, catalog_key in part5d_families:
        assert f'"{family}": "{catalog_key}"' in decisions_model_src, (
            f"models/decisions.js missing DECISION_FAMILY_TITLE_KEYS entry for '{family}'"
        )
    for required in (
        "REJECT_NOTE_MAX_LENGTH = 500",
        "REPO_TEXT_DECISION_FAMILIES",
        "export function isRepoTextDecisionFamily(",
        "export function isHashPreviewItem(",
        "export function isRefusedPreviewItem(",
        "export function isRepoTextPreviewItem(",
        "export function buildRoutingProposalApprovePayload(",
        "export function buildRoutingProposalRejectPayload(",
        "export function buildRoutingRestorePayload(",
        "export function buildRoutingDeactivatePayload(",
        "export function buildRoutingAutoApprovePayload(",
        "export function buildRubricsApprovePayload(",
        "export function buildRubricsRevokePayload(",
        "export function buildSuppressionsApprovePayload(",
        "export function buildSuppressionsRevokePayload(",
        "export function buildLearningDisablePayload(",
        "export function buildLearningEnablePayload(",
    ):
        assert required in decisions_model_src, f"models/decisions.js missing '{required}'"

    dialog_src = (UI_ROOT / "components" / "decision-dialog.js").read_text(encoding="utf-8")
    assert "preview.title" not in dialog_src, (
        "components/decision-dialog.js must never display server preview.title"
    )
    for required in (
        "optionalNote",
        "payload.version_id",
        "DECISION_FAMILIES.ROUTING_PROPOSAL_APPROVE",
        "DECISION_FAMILIES.ROUTING_PROPOSAL_REJECT",
        "DECISION_FAMILIES.ROUTING_RESTORE",
        "DECISION_FAMILIES.ROUTING_DEACTIVATE",
        "DECISION_FAMILIES.ROUTING_AUTO_APPROVE",
        "DECISION_FAMILIES.RUBRICS_APPROVE",
        "DECISION_FAMILIES.RUBRICS_REVOKE",
        "DECISION_FAMILIES.SUPPRESSIONS_APPROVE",
        "DECISION_FAMILIES.SUPPRESSIONS_REVOKE",
        "DECISION_FAMILIES.LEARNING_DISABLE",
        "DECISION_FAMILIES.LEARNING_ENABLE",
        "isRepoTextPreviewItem",
        "isHashPreviewItem",
        "isRefusedPreviewItem",
        'createElement("pre")',
        "agm-decision-repo-block",
        "agm-decision-hash",
        "decisions.previewHashLabel",
        "decisions.rejectNoteLabel",
    ):
        assert required in dialog_src, f"components/decision-dialog.js missing '{required}'"

    models_src = (UI_ROOT / "screens" / "models.js").read_text(encoding="utf-8")
    for required in (
        "openDecisionDialog",
        "DECISION_FAMILIES.ROUTING_PROPOSAL_APPROVE",
        "DECISION_FAMILIES.ROUTING_PROPOSAL_REJECT",
        "DECISION_FAMILIES.ROUTING_RESTORE",
        "DECISION_FAMILIES.ROUTING_DEACTIVATE",
        "DECISION_FAMILIES.ROUTING_AUTO_APPROVE",
        "buildRoutingProposalApprovePayload",
        "buildRoutingProposalRejectPayload",
        "buildRoutingRestorePayload",
        "buildRoutingDeactivatePayload",
        "buildRoutingAutoApprovePayload",
        "optionalNote: true",
        "agm-routing-proposal-card",
        "models.pendingProposalTitle",
        "models.proposalApprove",
        "models.proposalReject",
        "models.restoreTable",
        "models.deactivateTable",
        'kind: "danger"',
        "models.autoApproveLabel",
        "models.historyHeading",
        'row.status !== "SUPERSEDED"',
        '"role", "switch"',
    ):
        assert required in models_src, f"screens/models.js missing '{required}'"

    project_src = (UI_ROOT / "screens" / "project-detail.js").read_text(encoding="utf-8")
    for required in (
        'id: "rules"',
        "projectDetail.tabRules",
        "renderRulesTab(",
        "DECISION_FAMILIES.RUBRICS_APPROVE",
        "DECISION_FAMILIES.RUBRICS_REVOKE",
        "DECISION_FAMILIES.SUPPRESSIONS_APPROVE",
        "DECISION_FAMILIES.SUPPRESSIONS_REVOKE",
        "DECISION_FAMILIES.LEARNING_DISABLE",
        "DECISION_FAMILIES.LEARNING_ENABLE",
        "buildRubricsApprovePayload",
        "buildRubricsRevokePayload",
        "buildSuppressionsApprovePayload",
        "buildSuppressionsRevokePayload",
        "buildLearningDisablePayload",
        "buildLearningEnablePayload",
        "projectDetail.rulesApprove",
        "projectDetail.rulesRevoke",
        "projectDetail.learningToggleLabel",
        "agm-rules-grid",
        "agm-learning-toggle",
    ):
        assert required in project_src, f"screens/project-detail.js missing '{required}'"

    models_fx = _load_gui_fixture("models.json")
    assert isinstance(models_fx.get("proposal"), dict) and models_fx["proposal"].get("version_id"), (
        "models.json fixture must include a pending proposal with 'version_id'"
    )
    assert models_fx["proposal"].get("changes"), (
        "models.json fixture proposal must include tier changes"
    )
    history_rows = models_fx.get("history")
    assert isinstance(history_rows, list) and len(history_rows) >= 2, (
        "models.json fixture must include routing table history entries"
    )
    assert any(row.get("status") == "SUPERSEDED" for row in history_rows), (
        "models.json fixture history must include a SUPERSEDED version"
    )
    assert isinstance((models_fx.get("auto_approve") or {}).get("enabled"), bool), (
        "models.json fixture must include auto_approve.enabled boolean"
    )

    projects_fx = _load_gui_fixture("projects.json")
    proj0 = projects_fx["projects"][0]
    for section_key in ("repo_rubric", "repo_suppressions"):
        block = proj0.get(section_key)
        assert isinstance(block, dict), f"projects.json project[0] missing '{section_key}'"
        for field_name in ("state", "approve_command", "count", "refused_count", "hash", "approved_hash"):
            assert field_name in block, f"projects.json project[0].{section_key} missing '{field_name}'"

    css_src = (UI_ROOT / "styles" / "components.css").read_text(encoding="utf-8")
    for selector in (
        ".agm-routing-controls",
        ".agm-routing-proposal-card",
        ".agm-rules-grid",
        ".agm-learning-toggle",
        ".agm-decision-hash",
        ".agm-decision-repo-block",
    ):
        assert selector in css_src, f"styles/components.css missing '{selector}'"

    tr = _read_catalog("tr")
    en = _read_catalog("en")
    for family, catalog_key in part5d_families:
        assert tr.get(catalog_key, "").strip(), f"Missing tr.json title for family '{family}' ({catalog_key})"
        assert en.get(catalog_key, "").strip(), f"Missing en.json title for family '{family}' ({catalog_key})"

    assert tr["models.pendingProposalTitle"] == "Bekleyen yönlendirme önerisi"
    assert tr["models.proposalApprove"] == "Onayla"
    assert tr["models.proposalReject"] == "Reddet"
    assert tr["models.restoreTable"] == "Bu tabloyu geri yükle"
    assert tr["models.deactivateTable"] == "Tabloyu devre dışı bırak"
    assert tr["projectDetail.tabRules"] == "Depo kuralları"
    assert tr["projectDetail.rulesApprove"] == "Onayla"
    assert tr["projectDetail.rulesRevoke"] == "İptal et"
    assert tr["projectDetail.learningToggleLabel"] == "Öğrenme açık/kapalı"

    design_doc = (REPO_ROOT / "docs" / "gui-design.md").read_text(encoding="utf-8")
    for family, _ in part5d_families:
        assert family in design_doc, f"docs/gui-design.md missing family '{family}'"
    for required in ("Bekleyen yönlendirme önerisi", "Depo kuralları", "Öğrenme açık/kapalı"):
        assert required in design_doc, f"docs/gui-design.md missing '{required}'"


def test_part5e_starting_delivery() -> None:
    execution_job_fx = _load_gui_fixture("execution-job.json")
    assert execution_job_fx.get("kind") == "execution"
    assert execution_job_fx.get("state") == "SUCCEEDED"
    result_fx = execution_job_fx.get("result")
    assert isinstance(result_fx, dict), "execution-job.json fixture must include a 'result' object"
    expected_result_keys = {
        "status",
        "exec_id",
        "project_key",
        "run_id",
        "verified_finding_ids",
        "rolled_back_finding_ids",
        "skipped_reconciliation_ids",
        "review_branch",
    }
    assert set(result_fx.keys()) == expected_result_keys, (
        f"execution-job.json result keys mismatch: got={sorted(result_fx.keys())}, "
        f"expected={sorted(expected_result_keys)}"
    )
    assert result_fx["status"] in ("COMPLETED", "PARTIAL")
    assert isinstance(result_fx["exec_id"], str) and result_fx["exec_id"].strip()
    assert isinstance(result_fx["project_key"], str) and result_fx["project_key"].strip()
    assert isinstance(result_fx["run_id"], str) and result_fx["run_id"].strip()
    assert isinstance(result_fx["review_branch"], str) and result_fx["review_branch"].strip()
    assert isinstance(result_fx["verified_finding_ids"], list) and result_fx["verified_finding_ids"]
    assert "delivery" not in result_fx

    decisions_model_src = (UI_ROOT / "models" / "decisions.js").read_text(encoding="utf-8")
    for required in (
        'DELIVERY_START: "delivery.start"',
        '"delivery.start": "decisions.family.deliveryStart"',
        "export function buildDeliveryStartPayload(",
        "export function extractDecisionDeliveryJobId(",
        "project_key:",
        "exec_id:",
    ):
        assert required in decisions_model_src, f"models/decisions.js missing '{required}'"

    job_model_src = (UI_ROOT / "models" / "job-detail.js").read_text(encoding="utf-8")
    for required in (
        "export const EXECUTION_RESULT_KEYS = Object.freeze({",
        'DELIVERY_JOB_KIND = "delivery"',
        "DELIVERABLE_EXECUTION_STATUSES",
        "export function mapExecutionResult(",
        "export function extractExecutionRunId(",
        "export function extractExecutionProjectKey(",
        "export function extractExecutionDelivery(",
        "export function isDeliverableExecutionJob(",
        "export function matchesDeliveryJobForExecution(",
    ):
        assert required in job_model_src, f"models/job-detail.js missing '{required}'"

    dialog_src = (UI_ROOT / "components" / "decision-dialog.js").read_text(encoding="utf-8")
    assert "preview.title" not in dialog_src
    for required in (
        "DECISION_FAMILIES.DELIVERY_START",
        "decisions.actionDeliveryStart",
        "decisions.deliveryStartedToast",
        "agm-decision-warnings",
    ):
        assert required in dialog_src, f"components/decision-dialog.js missing '{required}'"
    assert dialog_src.index("agm-decision-warnings") < dialog_src.index(
        "renderPreviewItemsList(preview.items)"
    )

    panel_src = (UI_ROOT / "components" / "advisor-panel.js").read_text(encoding="utf-8")
    assert "preview.title" not in panel_src
    for required in (
        "DECISION_FAMILIES.DELIVERY_START",
        "extractDecisionDeliveryJobId",
        "decisions.openDeliveryJob",
        "agm-proposal-job-link",
        "/ui/jobs/",
    ):
        assert required in panel_src, f"components/advisor-panel.js missing '{required}'"

    job_src = (UI_ROOT / "screens" / "job-detail.js").read_text(encoding="utf-8")
    for required in (
        "DECISION_FAMILIES.DELIVERY_START",
        "buildDeliveryStartPayload",
        "extractDecisionDeliveryJobId",
        "isDeliverableExecutionJob",
        "extractExecutionDelivery",
        "matchesDeliveryJobForExecution",
        "jobDetail.deliverExecution",
        "decisions.deliveryStartedTitle",
        "decisions.openDeliveryJob",
        "agm-delivery-job-link-row",
        "/ui/jobs/",
    ):
        assert required in job_src, f"screens/job-detail.js missing '{required}'"

    run_src = (UI_ROOT / "screens" / "run-detail.js").read_text(encoding="utf-8")
    for required in (
        "DECISION_FAMILIES.DELIVERY_START",
        "buildDeliveryStartPayload",
        "extractDecisionDeliveryJobId",
        "isDeliverableExecutionJob",
        "extractExecutionRunId",
        "matchesDeliveryJobForExecution",
        "runDetail.deliverExecution",
        "decisions.deliveryStartedTitle",
        "decisions.openDeliveryJob",
        "agm-delivery-job-link-row",
        "/ui/jobs/",
    ):
        assert required in run_src, f"screens/run-detail.js missing '{required}'"

    css_src = (UI_ROOT / "styles" / "components.css").read_text(encoding="utf-8")
    for selector in (".agm-delivery-job-link-row", ".agm-proposal-job-link"):
        assert selector in css_src, f"styles/components.css missing '{selector}'"

    tr = _read_catalog("tr")
    en = _read_catalog("en")
    assert tr["decisions.family.deliveryStart"] == "Teslimatı başlat"
    assert en["decisions.family.deliveryStart"] == "Start delivery"
    assert tr["jobDetail.deliverExecution"] == "Teslim et"
    assert tr["runDetail.deliverExecution"] == "Teslim et"
    assert en["jobDetail.deliverExecution"] == "Deliver"
    assert en["runDetail.deliverExecution"] == "Deliver"
    for key in (
        "decisions.actionDeliveryStart",
        "decisions.deliveryStartedToast",
        "decisions.deliveryStartedTitle",
        "decisions.deliveryStartedBody",
        "decisions.openDeliveryJob",
        "jobDetail.executionId",
        "jobDetail.reviewBranch",
        "jobDetail.deliveryJob",
    ):
        assert tr.get(key, "").strip(), f"Missing tr.json key '{key}'"
        assert en.get(key, "").strip(), f"Missing en.json key '{key}'"

    design_doc = (REPO_ROOT / "docs" / "gui-design.md").read_text(encoding="utf-8")
    for required in ("delivery.start", "Teslim et", "Teslimatı başlat", "auto_merge", "EXECUTION_RESULT_KEYS"):
        assert required in design_doc, f"docs/gui-design.md missing '{required}'"


def test_alerts_bell_list_advisor_and_usage_providers() -> None:
    alerts_fx = _load_gui_fixture("alerts.json")
    assert isinstance(alerts_fx.get("alerts"), list) and len(alerts_fx["alerts"]) >= 4
    assert isinstance(alerts_fx.get("counts"), dict)
    for key in ("error", "warning", "info"):
        assert isinstance(alerts_fx["counts"].get(key), int)
    assert isinstance(alerts_fx.get("generated_at"), str) and alerts_fx["generated_at"].strip()
    assert any(row.get("dismissed") is True for row in alerts_fx["alerts"]), (
        "alerts.json fixture must include a dismissed alert"
    )
    assert any(row.get("dismissed") is False for row in alerts_fx["alerts"]), (
        "alerts.json fixture must include active alerts"
    )
    assert any((row.get("remedy") or {}).get("command") for row in alerts_fx["alerts"]), (
        "alerts.json fixture must include an alert with a copyable remedy.command"
    )
    assert any((row.get("remedy") or {}).get("screen") for row in alerts_fx["alerts"]), (
        "alerts.json fixture must include an alert with a remedy.screen route"
    )

    api_src = (UI_ROOT / "api.js").read_text(encoding="utf-8")
    for endpoint in (
        "/api/v1/alerts",
        "/ui/api/alerts/",
        "/dismiss",
        "/restore",
    ):
        assert endpoint in api_src, f"api.js missing alerts endpoint fragment '{endpoint}'"

    router_src = (UI_ROOT / "router.js").read_text(encoding="utf-8")
    assert 'first === "alerts"' in router_src and 'name: "alerts"' in router_src

    alerts_model_src = (UI_ROOT / "models" / "alerts.js").read_text(encoding="utf-8")
    for required in (
        "ALERTS_POLL_MS = 30000",
        "OVERVIEW_ALERTS_LIMIT = 5",
        "export const ALERT_CODE_KEYS = Object.freeze({",
        "export function mapAlertsDocument(",
        "export function selectAlertBadge(",
        "export function groupAlertsBySeverity(",
        "export function selectOverviewAlerts(",
        "export function resolveAlertCopy(",
        "export function buildAlertAdvisorPrompt(",
        "export function buildAlertScreenContext(",
    ):
        assert required in alerts_model_src, f"models/alerts.js missing '{required}'"

    expected_codes = (
        "job_failed",
        "verification_parked",
        "report_waiting",
        "lost_process",
        "quota_unreadable",
        "quota_low",
        "engine_stopped",
        "autostart_missing",
        "advisor_missing",
        "advisor_panel_unsupported",
        "permission_waiting",
        "attestation_drift",
        "cli_updated",
        "models_changed",
        "model_identity_changed",
        "backends_changed",
        "model_review_failed",
        "quota_pool_unknown",
        "published_index_unreadable",
        "routing_missing",
        "routing_unhealthy",
        "pinned_model_unavailable",
        "tool_missing",
        "notification_failed",
        "repo_unwritable",
        "report_publish_failed",
        "embedding_remote_failed",
        "repo_missing",
        "repositories_unregistered",
        "disk_low",
        "update_available",
        "update_failed",
    )
    code_block_match = re.search(
        r"export\s+const\s+ALERT_CODE_KEYS\s*=\s*Object\.freeze\(\{(.*?)\r?\n\}\);",
        alerts_model_src,
        re.DOTALL,
    )
    assert code_block_match is not None, "ALERT_CODE_KEYS not found in models/alerts.js"
    code_sections = {
        m.group(1): {p.group(1): p.group(3) for p in _JS_STRING_PROP_RE.finditer(m.group(2))}
        for m in _STATUS_SECTION_RE.finditer(code_block_match.group(1))
    }
    assert set(code_sections.keys()) == set(expected_codes), (
        f"ALERT_CODE_KEYS mismatch: got={sorted(code_sections.keys())}, expected={sorted(expected_codes)}"
    )

    tr = _read_catalog("tr")
    en = _read_catalog("en")
    for code in expected_codes:
        entry = code_sections[code]
        assert set(entry.keys()) == {"title", "detail", "remedy"}, (
            f"ALERT_CODE_KEYS.{code} must define title, detail, remedy"
        )
        for part, catalog_key in entry.items():
            assert tr.get(catalog_key, "").strip(), f"Missing tr.json key '{catalog_key}' for {code}.{part}"
            assert en.get(catalog_key, "").strip(), f"Missing en.json key '{catalog_key}' for {code}.{part}"

    advisor_model_src = (UI_ROOT / "models" / "advisor.js").read_text(encoding="utf-8")
    assert 'agimaestro_alerts: "advisor.tool.agimaestro_alerts"' in advisor_model_src
    assert tr.get("advisor.tool.agimaestro_alerts", "").strip()
    assert en.get("advisor.tool.agimaestro_alerts", "").strip()

    alert_list_src = (UI_ROOT / "components" / "alert-list.js").read_text(encoding="utf-8")
    for required in (
        "resolveAlertCopy",
        "groupAlertsBySeverity",
        "agm-api-detail",
        "agm-command-line",
        "alerts.go",
        "alerts.askAdvisor",
        "alerts.noAdvisorGoSettings",
        "/ui/settings",
        "alerts.dismiss",
        "alerts.restore",
        "alerts.showDismissed",
        "copyAlertCommand",
    ):
        assert required in alert_list_src, f"components/alert-list.js missing '{required}'"

    popover_src = (UI_ROOT / "components" / "alerts-popover.js").read_text(encoding="utf-8")
    for required in (
        "createAlertsStore",
        "renderAlertsBell",
        "ALERTS_POLL_MS",
        "selectAlertBadge",
        "streamOnlyWhenConnected: false",
        'eventTypes: ["job"]',
        'icon("bell"',
        "agm-alerts-popover",
        "FOCUSABLE_SELECTOR",
        '"Escape"',
        "/ui/alerts",
        "alerts.allAlerts",
    ):
        assert required in popover_src, f"components/alerts-popover.js missing '{required}'"

    alerts_screen_src = (UI_ROOT / "screens" / "alerts.js").read_text(encoding="utf-8")
    assert "renderAlertList(" in alerts_screen_src
    assert 'variant: "page"' in alerts_screen_src

    advisor_panel_src = (UI_ROOT / "components" / "advisor-panel.js").read_text(encoding="utf-8")
    for required in (
        "prefillMessage(",
        "isConfigured(",
        "onStateChange(",
        "contextOverride",
        "advisor.contextAlert",
    ):
        assert required in advisor_panel_src, f"components/advisor-panel.js missing '{required}'"

    shell_src = (UI_ROOT / "screens" / "shell.js").read_text(encoding="utf-8")
    for required in (
        "createAlertsStore",
        "renderAlertsBell",
        "renderAlerts",
        'id: "alerts"',
        'path: "/ui/alerts"',
        'icon: "bell"',
        "selectAlertBadge",
        "buildAlertAdvisorPrompt",
        "buildAlertScreenContext",
        "advisorPanel.prefillMessage",
        "agm-header-right",
    ):
        assert required in shell_src, f"screens/shell.js missing '{required}'"

    overview_src = (UI_ROOT / "screens" / "overview.js").read_text(encoding="utf-8")
    for required in (
        "renderAlertsCard",
        "selectOverviewAlerts",
        "OVERVIEW_ALERTS_LIMIT",
        "overview.alertsHeading",
        "overview.alertsViewAll",
        "/ui/alerts",
        "agm-overview-alerts-card",
    ):
        assert required in overview_src, f"screens/overview.js missing '{required}'"
    assert overview_src.index("container.appendChild(alertsSlot)") < overview_src.index(
        "container.appendChild(statusSlot)"
    ), "screens/overview.js must mount the Alerts card at the top above Engine status"

    usage_fx = _load_gui_fixture("usage.json")
    assert usage_fx["quota"]["windows"], "usage.json fixture must include quota windows"
    for win in usage_fx["quota"]["windows"]:
        assert isinstance(win.get("provider"), str) and win["provider"].strip(), (
            f"usage.json quota window {win.get('pool')!r} must include 'provider'"
        )
        assert isinstance(win.get("via"), str) and win["via"].strip(), (
            f"usage.json quota window {win.get('pool')!r} must include 'via'"
        )
    assert any(win.get("provider") == "google-antigravity" for win in usage_fx["quota"]["windows"])
    assert any(win.get("percent_left") is None for win in usage_fx["quota"]["windows"])

    usage_model_src = (UI_ROOT / "models" / "usage.js").read_text(encoding="utf-8")
    for required in (
        'provider: "provider"',
        'via: "via"',
        "POOL_PROVIDER_KEYS",
        "formatPoolDisplayName",
        "formatPoolProviderLabel",
        "formatPoolHeadline",
    ):
        assert required in usage_model_src, f"models/usage.js missing '{required}'"

    usage_screen_src = (UI_ROOT / "screens" / "usage.js").read_text(encoding="utf-8")
    for required in (
        "formatPoolHeadline",
        "agm-meter-provider",
        "agm-meter-unreadable",
        "usage.quotaUnreadableInfo",
    ):
        assert required in usage_screen_src, f"screens/usage.js missing '{required}'"

    css_src = (UI_ROOT / "styles" / "components.css").read_text(encoding="utf-8")
    for selector in (
        ".agm-alert-bell-wrap",
        ".agm-alert-bell-badge--danger",
        ".agm-alert-bell-badge--warning",
        ".agm-alerts-popover",
        "width: 420px;",
        ".agm-alert-list",
        ".agm-overview-alerts-card",
        ".agm-meter-provider",
        ".agm-meter-unreadable",
    ):
        assert selector in css_src, f"styles/components.css missing '{selector}'"

    assert tr["overview.alertsHeading"] == "Uyarılar"
    assert tr["overview.alertsViewAll"] == "Tümünü gör"
    assert tr["alerts.allAlerts"] == "Tüm uyarılar"
    assert tr["alerts.go"] == "Aç"
    assert tr["alerts.askAdvisor"] == "Danışmana sor"
    assert tr["alerts.dismiss"] == "Gizle"
    assert tr["alerts.restore"] == "Geri getir"
    assert tr["alerts.showDismissed"] == "Gizlenenleri göster"
    assert tr["usage.poolClaudeGpt"] == "Claude ve GPT modelleri"
    assert tr["usage.providerGoogleAntigravityVia"] == "Antigravity (Google) üzerinden"
    assert tr["usage.providerGoogleAntigravity"] == "Antigravity (Google)"
    assert tr["usage.providerMistral"] == "Mistral (Vibe)"
    assert tr["usage.providerAnthropic"] == "Anthropic (Claude CLI)"
    assert tr["usage.providerOpenai"] == "OpenAI (Codex CLI)"
    assert tr["usage.providerLocal"] == "Yerel (Ollama)"
    assert tr["usage.quotaUnreadableInfo"].startswith("AGI Maestro bu havuzda ne kadar kota kaldığını okuyamıyor")

    design_doc = (REPO_ROOT / "docs" / "gui-design.md").read_text(encoding="utf-8")
    for required in (
        "GET /api/v1/alerts",
        "420px",
        "/ui/alerts",
        "Danışmana sor",
        "Tümünü gör",
        "quota_unreadable",
    ):
        assert required in design_doc, f"docs/gui-design.md missing '{required}'"


def test_usage_read_age_stale_marker_and_localized_reasons() -> None:
    """The Usage screen says how old a reading is, marks a stale one, and localizes the reasons and window names."""
    usage_fx = _load_gui_fixture("usage.json")
    for win in usage_fx["quota"]["windows"]:
        for field in ("stale", "expired", "percent_left_before_reset"):
            assert field in win, f"usage.json quota window {win.get('pool')!r} must include '{field}'"
        assert isinstance(win["stale"], bool) and isinstance(win["expired"], bool)
        assert "reason_code" in win["forecast"], (
            f"usage.json quota window {win.get('pool')!r} forecast must include 'reason_code'"
        )

    usage_model_src = (UI_ROOT / "models" / "usage.js").read_text(encoding="utf-8")
    for required in (
        'percentLeftBeforeReset: "percent_left_before_reset"',
        'stale: "stale"',
        'expired: "expired"',
        'reasonCode: "reason_code"',
        "export const WINDOW_NAME_KEYS = Object.freeze({",
        "export const REASON_CODE_KEYS = Object.freeze({",
        "export function formatWindowName(",
        "export function formatForecastReason(",
    ):
        assert required in usage_model_src, f"models/usage.js missing '{required}'"

    tr = _read_catalog("tr")
    en = _read_catalog("en")
    for const_name in ("WINDOW_NAME_KEYS", "REASON_CODE_KEYS"):
        block_match = re.search(
            rf"export\s+const\s+{const_name}\s*=\s*Object\.freeze\(\{{(.*?)\r?\n\}}\);",
            usage_model_src,
            re.DOTALL,
        )
        assert block_match is not None, f"{const_name} not found in models/usage.js"
        entries = {m.group(1): m.group(3) for m in _JS_STRING_PROP_RE.finditer(block_match.group(1))}
        assert entries, f"{const_name} must not be empty"
        for label, catalog_key in entries.items():
            assert catalog_key.startswith("usage."), f"{const_name}.{label} must name a usage.* key"
            assert tr.get(catalog_key, "").strip(), f"Missing tr.json key '{catalog_key}' for {const_name}.{label}"
            assert en.get(catalog_key, "").strip(), f"Missing en.json key '{catalog_key}' for {const_name}.{label}"

    # Every reason the document can carry has a code, and every code has a catalog key.
    from agi_maestro import usage as usage_module

    reason_block = re.search(
        r"export\s+const\s+REASON_CODE_KEYS\s*=\s*Object\.freeze\(\{(.*?)\r?\n\}\);",
        usage_model_src,
        re.DOTALL,
    )
    assert reason_block is not None
    codes = {m.group(1) for m in _JS_STRING_PROP_RE.finditer(reason_block.group(1))}
    assert codes == set(usage_module.REASON_CODES.values()), (
        f"REASON_CODE_KEYS mismatch: model={sorted(codes)}, document={sorted(usage_module.REASON_CODES.values())}"
    )

    usage_screen_src = (UI_ROOT / "screens" / "usage.js").read_text(encoding="utf-8")
    for required in (
        "formatWindowName",
        "formatForecastReason",
        "formatRelativeTime",
        "usage.readAt",
        "usage.readAtUnknown",
        "usage.staleBadge",
        "usage.staleInfo",
        "usage.quotaRefreshed",
        "usage.quotaRefreshFailed",
        "refreshUsageQuota",
        "agm-meter-stale",
        "agm-meter-read-at",
    ):
        assert required in usage_screen_src, f"screens/usage.js missing '{required}'"
    # The refresh button asks the server to re-read the quota before it reloads the document.
    assert usage_screen_src.index("refreshUsageQuota()") < usage_screen_src.index("await load({ userTriggered })")

    api_src = (UI_ROOT / "api.js").read_text(encoding="utf-8")
    assert "/ui/api/usage/quota-refresh" in api_src
    assert "export function refreshUsageQuota(" in api_src

    assert tr["usage.readAt"] == "Okundu: {time}"
    assert tr["usage.staleBadge"] == "Eski okuma"
    assert tr["usage.window.fiveHour"] == "Beş saatlik pencere"
    assert tr["usage.window.weekly"] == "Haftalık pencere"
    assert tr["usage.reason.alreadyReset"] == "pencere zaten sıfırlandı"
    assert tr["usage.reason.noReader"] == "bu havuz için okuyucu yok"
    assert en["usage.readAt"] == "Read: {time}"
    assert en["usage.window.fiveHour"] == "Five-hour window"
    assert en["usage.reason.alreadyReset"] == "the window has already reset"

    design_doc = (REPO_ROOT / "docs" / "gui-design.md").read_text(encoding="utf-8")
    for required in ("Okundu:", "usage.staleBadge", "/ui/api/usage/quota-refresh"):
        assert required in design_doc, f"docs/gui-design.md missing '{required}'"


def test_phase9_part3_operations_classes_alerts_and_elevation() -> None:
    routine_families = (
        ("audit.start", "decisions.family.auditStart"),
        ("schedule.run_now", "decisions.family.scheduleRunNow"),
        ("jobs.cancel", "decisions.family.jobsCancel"),
        ("jobs.resume", "decisions.family.jobsResume"),
        ("verification.recover", "decisions.family.verificationRecover"),
        ("maintenance.backup", "decisions.family.maintenanceBackup"),
        ("maintenance.integrity_check", "decisions.family.maintenanceIntegrityCheck"),
        ("maintenance.prune", "decisions.family.maintenancePrune"),
        ("notify.test", "decisions.family.notifyTest"),
        ("gui.logout_all", "decisions.family.guiLogoutAll"),
    )

    decision_preview_fx = _load_gui_fixture("decision-preview.json")
    assert decision_preview_fx.get("class") in ("routine", "critical", "offmachine"), (
        "decision-preview.json fixture must include 'class'"
    )
    assert decision_preview_fx.get("critical") is (decision_preview_fx.get("class") != "routine")

    proposals_fx = _load_gui_fixture("advisor-proposals.json")
    for prop in proposals_fx.get("proposals", []):
        prev = prop.get("preview") or {}
        assert prev.get("class") in ("routine", "critical", "offmachine"), (
            f"advisor-proposals.json proposal {prop.get('proposal_id')!r} preview missing 'class'"
        )
        assert prev.get("critical") is (prev.get("class") != "routine")

    alerts_fx = _load_gui_fixture("alerts.json")
    op_alerts = [row for row in alerts_fx["alerts"] if (row.get("remedy") or {}).get("operation")]
    assert op_alerts, "alerts.json fixture must include an alert with remedy.operation"
    first_op = op_alerts[0]["remedy"]["operation"]
    _verify_model_keys(
        "alerts.js",
        "ALERT_REMEDY_OPERATION_KEYS",
        {
            "operation": first_op,
        },
    )
    assert first_op["family"] == "verification.recover"
    assert isinstance(first_op["payload"], dict) and first_op["payload"].get("action") == "requeue"
    assert isinstance(first_op["label"], str) and first_op["label"].strip()
    assert any((row.get("remedy") or {}).get("operation") is None for row in alerts_fx["alerts"])

    api_src = (UI_ROOT / "api.js").read_text(encoding="utf-8")
    for required in (
        "/ui/api/ops/preview",
        "/ui/api/ops/commit",
        "/ui/api/elevate",
        "export function previewOperation(",
        "export function commitOperation(",
        "export function elevateSession(",
        "export function onElevationChange(",
        "export function setElevatedUntil(",
        "export async function refreshElevationState(",
    ):
        assert required in api_src, f"api.js missing '{required}'"

    app_src = (UI_ROOT / "app.js").read_text(encoding="utf-8")
    for required in ("elevated_until", "setElevatedUntil", "refreshElevationState"):
        assert required in app_src, f"app.js missing '{required}'"

    decisions_model_src = (UI_ROOT / "models" / "decisions.js").read_text(encoding="utf-8")
    for family, catalog_key in routine_families:
        assert f'"{family}": "{catalog_key}"' in decisions_model_src, (
            f"models/decisions.js missing DECISION_FAMILY_TITLE_KEYS entry for '{family}'"
        )
    for required in (
        'operationClass: "class"',
        "export const OPERATION_CLASSES = Object.freeze({",
        'ROUTINE: "routine"',
        'CRITICAL: "critical"',
        'OFFMACHINE: "offmachine"',
        "export const OPERATION_CLASS_LABEL_KEYS = Object.freeze({",
        "export function normalizeOperationClass(",
        "export function operationClassLabelKey(",
        "export function buildAuditStartPayload(",
        "replace_pending_report",
        "export function buildScheduleRunNowPayload(",
        "export function buildJobsCancelPayload(",
        "export function buildJobsResumePayload(",
        "export function buildVerificationRecoverPayload(",
        "export function buildMaintenanceBackupPayload(",
        "export function buildMaintenanceIntegrityCheckPayload(",
        "export function buildMaintenancePrunePayload(",
        "export function buildNotifyTestPayload(",
        "export function buildGuiLogoutAllPayload(",
    ):
        assert required in decisions_model_src, f"models/decisions.js missing '{required}'"

    dialog_src = (UI_ROOT / "components" / "decision-dialog.js").read_text(encoding="utf-8")
    assert "preview.title" not in dialog_src
    for required in (
        "previewOperation",
        "commitOperation",
        "OPERATION_CLASSES.ROUTINE",
        "OPERATION_CLASSES.CRITICAL",
        "OPERATION_CLASSES.OFFMACHINE",
        "operationClassLabelKey",
        "agm-decision-offmachine-box",
        "decisions.offmachineBoxTitle",
        "decisions.offmachinePasswordNote",
        "export function openAuditStartDialog(",
        "replacePendingReport",
        "agm-audit-replace-box",
        "ops.auditProfileLabel",
        "ops.replaceWaitingReportLabel",
        "refreshElevationState",
        "setElevatedUntil",
    ):
        assert required in dialog_src, f"components/decision-dialog.js missing '{required}'"

    projects_src = (UI_ROOT / "screens" / "projects.js").read_text(encoding="utf-8")
    for required in ("openAuditStartDialog", "ops.startAudit", "getSettings", "extractSettingChoices"):
        assert required in projects_src, f"screens/projects.js missing '{required}'"

    project_detail_src = (UI_ROOT / "screens" / "project-detail.js").read_text(encoding="utf-8")
    for required in (
        "openAuditStartDialog",
        "ops.startAudit",
        "DECISION_FAMILIES.SCHEDULE_RUN_NOW",
        "buildScheduleRunNowPayload",
        "ops.runScheduleNow",
    ):
        assert required in project_detail_src, f"screens/project-detail.js missing '{required}'"

    jobs_model_src = (UI_ROOT / "models" / "jobs.js").read_text(encoding="utf-8")
    for required in (
        "CANCELLABLE_JOB_STATES",
        "export function isJobCancellable(",
        "export function isJobResumable(",
    ):
        assert required in jobs_model_src, f"models/jobs.js missing '{required}'"

    jobs_src = (UI_ROOT / "screens" / "jobs.js").read_text(encoding="utf-8")
    for required in (
        "openDecisionDialog",
        "DECISION_FAMILIES.JOBS_CANCEL",
        "DECISION_FAMILIES.JOBS_RESUME",
        "DECISION_FAMILIES.SCHEDULE_RUN_NOW",
        "isJobCancellable",
        "isJobResumable",
        "ops.cancelJob",
        "ops.resumeJob",
        "ops.runScheduleNow",
    ):
        assert required in jobs_src, f"screens/jobs.js missing '{required}'"

    job_detail_src = (UI_ROOT / "screens" / "job-detail.js").read_text(encoding="utf-8")
    for required in (
        "DECISION_FAMILIES.JOBS_CANCEL",
        "DECISION_FAMILIES.JOBS_RESUME",
        "buildJobsCancelPayload",
        "buildJobsResumePayload",
        "isJobCancellable",
        "isJobResumable",
        "ops.cancelJob",
        "ops.resumeJob",
    ):
        assert required in job_detail_src, f"screens/job-detail.js missing '{required}'"

    run_model_src = (UI_ROOT / "models" / "run.js").read_text(encoding="utf-8")
    for required in (
        "RECOVERABLE_VERIFICATION_STATUSES",
        '"VERIFICATION_FAILED"',
        '"VERIFICATION_BLOCKED"',
        "export function isVerificationRecoverableRun(",
    ):
        assert required in run_model_src, f"models/run.js missing '{required}'"

    run_detail_src = (UI_ROOT / "screens" / "run-detail.js").read_text(encoding="utf-8")
    for required in (
        "DECISION_FAMILIES.VERIFICATION_RECOVER",
        "buildVerificationRecoverPayload",
        "isVerificationRecoverableRun",
        "runDetail.requeueVerification",
        '"requeue"',
    ):
        assert required in run_detail_src, f"screens/run-detail.js missing '{required}'"

    engine_src = (UI_ROOT / "screens" / "engine.js").read_text(encoding="utf-8")
    for required in (
        "openDecisionDialog",
        "DECISION_FAMILIES.MAINTENANCE_BACKUP",
        "DECISION_FAMILIES.MAINTENANCE_INTEGRITY_CHECK",
        "DECISION_FAMILIES.MAINTENANCE_PRUNE",
        "DECISION_FAMILIES.NOTIFY_TEST",
        "buildMaintenancePrunePayload(true)",
        "buildMaintenancePrunePayload(false)",
        "engine.maintenanceCardHeading",
        "engine.actionBackup",
        "engine.actionIntegrityCheck",
        "engine.actionPrune",
        "engine.actionPruneApply",
        "engine.actionNotifyTest",
        "agm-maintenance-card",
    ):
        assert required in engine_src, f"screens/engine.js missing '{required}'"

    settings_src = (UI_ROOT / "screens" / "settings.js").read_text(encoding="utf-8")
    for required in (
        "elevateSession",
        "openElevateDialog",
        "DECISION_FAMILIES.GUI_LOGOUT_ALL",
        "buildGuiLogoutAllPayload",
        "onElevationChange",
        "settings.elevateButton",
        "settings.logoutAllButton",
        'type = "password"',
        'autocomplete = "current-password"',
    ):
        assert required in settings_src, f"screens/settings.js missing '{required}'"

    alert_list_src = (UI_ROOT / "components" / "alert-list.js").read_text(encoding="utf-8")
    for required in ("item.remedy.operation", "onRunOperation", "agm-alert-operation-btn", 'kind: "primary"'):
        assert required in alert_list_src, f"components/alert-list.js missing '{required}'"

    popover_src = (UI_ROOT / "components" / "alerts-popover.js").read_text(encoding="utf-8")
    assert "onRunOperation" in popover_src

    alerts_screen_src = (UI_ROOT / "screens" / "alerts.js").read_text(encoding="utf-8")
    assert "onRunOperation" in alerts_screen_src

    shell_src = (UI_ROOT / "screens" / "shell.js").read_text(encoding="utf-8")
    for required in (
        "onElevationChange",
        "agm-elevation-badge",
        "header.elevatedBadge",
        "handleRunAlertOperation",
        "openDecisionDialog",
        "onRunOperation: handleRunAlertOperation",
    ):
        assert required in shell_src, f"screens/shell.js missing '{required}'"

    css_src = (UI_ROOT / "styles" / "components.css").read_text(encoding="utf-8")
    for selector in (
        ".agm-decision-offmachine-box",
        ".agm-audit-replace-box",
        ".agm-row-actions",
        ".agm-maintenance-card",
        ".agm-elevation-badge",
        ".agm-alert-operation-btn",
    ):
        assert selector in css_src, f"styles/components.css missing '{selector}'"

    tr = _read_catalog("tr")
    en = _read_catalog("en")
    for family, catalog_key in routine_families:
        assert tr.get(catalog_key, "").strip(), f"Missing tr.json title for family '{family}'"
        assert en.get(catalog_key, "").strip(), f"Missing en.json title for family '{family}'"
    for cls_key in (
        "decisions.class.routine",
        "decisions.class.critical",
        "decisions.class.offmachine",
    ):
        assert tr.get(cls_key, "").strip(), f"Missing tr.json class label '{cls_key}'"
        assert en.get(cls_key, "").strip(), f"Missing en.json class label '{cls_key}'"

    assert tr["ops.startAudit"] == "Denetim başlat"
    assert tr["ops.cancelJob"] == "İptal et"
    assert tr["ops.resumeJob"] == "Sürdür"
    assert tr["ops.runScheduleNow"] == "Şimdi çalıştır"
    assert tr["runDetail.requeueVerification"] == "Doğrulamayı yeniden kuyruğa al"
    assert tr["engine.maintenanceCardHeading"] == "Bakım"
    assert tr["engine.actionBackup"] == "Yedek al"
    assert tr["engine.actionIntegrityCheck"] == "Bütünlük denetimi"
    assert tr["engine.actionPrune"] == "Temizlik"
    assert tr["engine.actionNotifyTest"] == "Deneme bildirimi"
    assert tr["settings.logoutAllButton"] == "Her yerden çıkış yap"
    assert tr["settings.elevateButton"] == "Onay süresini başlat"
    assert tr["header.elevatedBadge"] == "Parola onaylı · {minutes} dk"

    design_doc = (REPO_ROOT / "docs" / "gui-design.md").read_text(encoding="utf-8")
    for required in (
        "/ui/api/ops/preview",
        "/ui/api/ops/commit",
        "/ui/api/elevate",
        "offmachine",
        "remedy.operation",
        "elevated_until",
        "audit.start",
        "maintenance.prune",
        "gui.logout_all",
    ):
        assert required in design_doc, f"docs/gui-design.md missing '{required}'"


def test_phase9_part4_full_settings_schedules_projects_policy_and_advisor() -> None:
    part4_families = (
        ("config.set_table", "decisions.family.configSetTable"),
        ("schedule.set", "decisions.family.scheduleSet"),
        ("schedule.enable", "decisions.family.scheduleEnable"),
        ("schedule.disable", "decisions.family.scheduleDisable"),
        ("project.register", "decisions.family.projectRegister"),
        ("project.remove", "decisions.family.projectRemove"),
        ("apply_policy.set", "decisions.family.applyPolicySet"),
        ("apply_policy.remove", "decisions.family.applyPolicyRemove"),
        ("advisor.set", "decisions.family.advisorSet"),
    )

    # Full grouped settings fixture and SETTINGS_GROUPS_KEYS coverage.
    settings_fx = _load_gui_fixture("settings.json")
    groups_fx = settings_fx.get("groups")
    assert isinstance(groups_fx, list) and groups_fx, "settings.json fixture must include 'groups'"
    keys_group = next(g for g in groups_fx if g.get("kind") == "keys")
    list_group = next(g for g in groups_fx if g.get("kind") == "list")
    map_group = next(g for g in groups_fx if g.get("kind") == "map")
    schema_with_choices = next(f for f in list_group["item_schema"] if "choices" in f)

    _verify_model_keys(
        "settings.js",
        "SETTINGS_GROUPS_KEYS",
        {
            "root": settings_fx,
            "group": keys_group,
            "keysGroup": keys_group,
            "listGroup": list_group,
            "mapGroup": map_group,
            "schemaField": list_group["item_schema"][0],
            "schemaFieldChoices": schema_with_choices,
        },
    )

    observed_types = {
        row.get("type")
        for g in groups_fx
        if g.get("kind") == "keys"
        for row in g.get("settings", [])
    }
    expected_types = {"integer", "number", "boolean", "string", "choice", "string_list", "path", "url"}
    assert expected_types.issubset(observed_types), (
        f"settings.json groups missing types: {sorted(expected_types - observed_types)}"
    )
    list_tables = {g["table"] for g in groups_fx if g.get("kind") == "list"}
    assert {"rubrics", "benchmarks", "ui_flows"}.issubset(list_tables)
    map_tables = {g["table"] for g in groups_fx if g.get("kind") == "map"}
    assert {"profiles", "budget", "quota.reserve", "backends"}.issubset(map_tables)

    # Apply policy fixture and APPLY_POLICY_KEYS coverage.
    apply_policy_fx = _load_gui_fixture("apply-policy.json")
    _verify_model_keys(
        "apply-policy.js",
        "APPLY_POLICY_KEYS",
        {
            "root": apply_policy_fx,
            "storedEntry": apply_policy_fx["stored"][0],
            "policy": apply_policy_fx["effective_policy"],
        },
    )

    api_src = (UI_ROOT / "api.js").read_text(encoding="utf-8")
    assert "/api/v1/apply-policy" in api_src
    assert "export function getApplyPolicy(" in api_src

    decisions_model_src = (UI_ROOT / "models" / "decisions.js").read_text(encoding="utf-8")
    for family, catalog_key in part4_families:
        assert f'"{family}": "{catalog_key}"' in decisions_model_src, (
            f"models/decisions.js missing DECISION_FAMILY_TITLE_KEYS entry for '{family}'"
        )
    for required in (
        "export function buildConfigSetTablePayload(",
        "export function buildScheduleSetPayload(",
        "export function buildScheduleEnablePayload(",
        "export function buildScheduleDisablePayload(",
        "export function buildProjectRegisterPayload(",
        "export function buildProjectRemovePayload(",
        "export function buildApplyPolicySetPayload(",
        "export function buildApplyPolicyRemovePayload(",
        "export function buildAdvisorSetPayload(",
    ):
        assert required in decisions_model_src, f"models/decisions.js missing '{required}'"

    dialog_src = (UI_ROOT / "components" / "decision-dialog.js").read_text(encoding="utf-8")
    assert "preview.title" not in dialog_src
    for required in (
        "DECISION_FAMILIES.CONFIG_SET_TABLE",
        "DECISION_FAMILIES.SCHEDULE_SET",
        "DECISION_FAMILIES.SCHEDULE_ENABLE",
        "DECISION_FAMILIES.SCHEDULE_DISABLE",
        "DECISION_FAMILIES.PROJECT_REGISTER",
        "DECISION_FAMILIES.PROJECT_REMOVE",
        "DECISION_FAMILIES.APPLY_POLICY_SET",
        "DECISION_FAMILIES.APPLY_POLICY_REMOVE",
        "DECISION_FAMILIES.ADVISOR_SET",
        "export function openScheduleCronDialog(",
        "agm-cron-preview",
        "payload.table",
        "payload.backend",
    ):
        assert required in dialog_src, f"components/decision-dialog.js missing '{required}'"

    settings_model_src = (UI_ROOT / "models" / "settings.js").read_text(encoding="utf-8")
    group_label_block = re.search(
        r"export\s+const\s+SETTINGS_GROUP_LABEL_KEYS\s*=\s*Object\.freeze\(\{(.*?)\r?\n\}\);",
        settings_model_src,
        re.DOTALL,
    )
    assert group_label_block is not None, "SETTINGS_GROUP_LABEL_KEYS not found in models/settings.js"
    group_label_keys = [
        m.group(2)
        for m in re.finditer(r""":\s*(['"])([^'"\n]+)\1""", group_label_block.group(1))
    ]
    assert len(group_label_keys) >= 18

    tr = _read_catalog("tr")
    en = _read_catalog("en")
    for catalog_key in group_label_keys:
        assert tr.get(catalog_key, "").strip(), f"Missing tr.json group label '{catalog_key}'"
        assert en.get(catalog_key, "").strip(), f"Missing en.json group label '{catalog_key}'"
    for family, catalog_key in part4_families:
        assert tr.get(catalog_key, "").strip(), f"Missing tr.json title for family '{family}'"
        assert en.get(catalog_key, "").strip(), f"Missing en.json title for family '{family}'"

    settings_src = (UI_ROOT / "screens" / "settings.js").read_text(encoding="utf-8")
    for required in (
        "agm-settings-search",
        "agm-settings-index",
        "agm-settings-group",
        "agm-settings-group-toggle",
        "agm-settings-map-card",
        "agm-setting-path-url-note",
        "settings.pathUrlCriticalNote",
        "chipsInput(",
        "sideSheet(",
        "renderSchemaForm(",
        "renderApplyPolicyCard(",
        "renderAdvisorSection(",
        "DECISION_FAMILIES.CONFIG_SET_TABLE",
        "DECISION_FAMILIES.APPLY_POLICY_SET",
        "DECISION_FAMILIES.APPLY_POLICY_REMOVE",
        "DECISION_FAMILIES.ADVISOR_SET",
        "buildConfigSetTablePayload",
        "buildAdvisorSetPayload",
        "onAdvisorChanged",
        "filterSettingsGroups",
        "getAgents",
        "getModels",
        "getApplyPolicy",
    ):
        assert required in settings_src, f"screens/settings.js missing '{required}'"

    jobs_src = (UI_ROOT / "screens" / "jobs.js").read_text(encoding="utf-8")
    for required in (
        "openScheduleCronDialog",
        "DECISION_FAMILIES.SCHEDULE_ENABLE",
        "DECISION_FAMILIES.SCHEDULE_DISABLE",
        "buildScheduleEnablePayload",
        "buildScheduleDisablePayload",
        "jobs.editCron",
        '"role", "switch"',
    ):
        assert required in jobs_src, f"screens/jobs.js missing '{required}'"

    projects_src = (UI_ROOT / "screens" / "projects.js").read_text(encoding="utf-8")
    for required in (
        "openRegisterProjectDialog",
        "DECISION_FAMILIES.PROJECT_REGISTER",
        "buildProjectRegisterPayload",
        "projects.addProject",
        "projects.registerKeyLabel",
        "projects.registerPathLabel",
        "projects.registerNameLabel",
        "projects.registerCronLabel",
    ):
        assert required in projects_src, f"screens/projects.js missing '{required}'"

    project_detail_src = (UI_ROOT / "screens" / "project-detail.js").read_text(encoding="utf-8")
    for required in (
        "DECISION_FAMILIES.PROJECT_REMOVE",
        "buildProjectRemovePayload",
        "projectDetail.disableProject",
        'kind: "danger"',
        "renderApplyPolicyCard",
        "DECISION_FAMILIES.APPLY_POLICY_SET",
        "DECISION_FAMILIES.APPLY_POLICY_REMOVE",
        "openScheduleCronDialog",
        "DECISION_FAMILIES.SCHEDULE_ENABLE",
        "DECISION_FAMILIES.SCHEDULE_DISABLE",
    ):
        assert required in project_detail_src, f"screens/project-detail.js missing '{required}'"

    shell_src = (UI_ROOT / "screens" / "shell.js").read_text(encoding="utf-8")
    assert "onAdvisorChanged" in shell_src

    assert tr["projects.addProject"] == "Proje ekle"
    assert tr["projectDetail.disableProject"] == "Projeyi devre dışı bırak"
    assert tr["settings.pathUrlCriticalNote"].startswith("Kritik:")
    assert en["settings.pathUrlCriticalNote"].lower().startswith("critical:")

    css_src = (UI_ROOT / "styles" / "components.css").read_text(encoding="utf-8")
    for selector in (
        ".agm-settings-layout",
        ".agm-settings-index",
        ".agm-settings-group",
        ".agm-settings-map-card",
        ".agm-setting-path-url-note",
        ".agm-chips-editor",
        ".agm-side-sheet",
        ".agm-apply-policy-card",
        ".agm-cron-preview",
    ):
        assert selector in css_src, f"styles/components.css missing '{selector}'"

    design_doc = (REPO_ROOT / "docs" / "gui-design.md").read_text(encoding="utf-8")
    for required in (
        "config.set_table",
        "schedule.set",
        "project.register",
        "project.remove",
        "apply_policy.set",
        "advisor.set",
        "Proje ekle",
        "Projeyi devre dışı bırak",
        "components/side-sheet.js",
        "components/chips-input.js",
        "components/apply-policy-card.js",
    ):
        assert required in design_doc, f"docs/gui-design.md missing '{required}'"


def test_phase9_part5_model_operations_replan_execution_and_engine_control() -> None:
    part5_families = (
        ("models.sync", "decisions.family.modelsSync", "decisions.actionModelsSync"),
        ("models.measure", "decisions.family.modelsMeasure", "decisions.actionModelsMeasure"),
        ("models.probe", "decisions.family.modelsProbe", "decisions.actionModelsProbe"),
        ("models.research", "decisions.family.modelsResearch", "decisions.actionModelsResearch"),
        ("models.evidence", "decisions.family.modelsEvidence", "decisions.actionModelsEvidence"),
        ("models.setup", "decisions.family.modelsSetup", "decisions.actionModelsSetup"),
        ("models.propose", "decisions.family.modelsPropose", "decisions.actionModelsPropose"),
        ("remediations.replan", "decisions.family.remediationsReplan", "decisions.actionRemediationsReplan"),
        ("execution.start", "decisions.family.executionStart", "decisions.actionExecutionStart"),
        ("engine.restart", "decisions.family.engineRestart", "decisions.actionEngineRestart"),
        ("engine.stop", "decisions.family.engineStop", "decisions.actionEngineStop"),
    )

    previews_fx = _load_gui_fixture("operation-previews.json")
    previews_map = previews_fx.get("previews")
    assert isinstance(previews_map, dict), "operation-previews.json must contain a 'previews' object"
    expected_families = {family for family, _, _ in part5_families}
    assert set(previews_map.keys()) == expected_families, (
        f"operation-previews.json families mismatch: got={sorted(previews_map.keys())}, "
        f"expected={sorted(expected_families)}"
    )
    for family, preview in previews_map.items():
        assert isinstance(preview, dict), f"Preview for '{family}' must be an object"
        assert preview.get("family") == family
        assert preview.get("class") == "critical", f"'{family}' preview must have class 'critical'"
        assert preview.get("critical") is True, f"'{family}' preview must have critical=True"
        assert isinstance(preview.get("items"), list) and preview["items"], (
            f"'{family}' preview must contain at least one item"
        )
        assert isinstance(preview.get("warnings"), list)
        assert isinstance(preview.get("preview_token"), str) and preview["preview_token"].strip()
        assert isinstance(preview.get("expires_at"), str) and preview["expires_at"].strip()
        _verify_model_keys(
            "decisions.js",
            "DECISION_PREVIEW_KEYS",
            {
                "root": preview,
                "item": preview["items"][0],
            },
        )

    alerts_fx = _load_gui_fixture("alerts.json")
    # The fixture still carries one alert with a remedy operation, so the operation card has something to render.
    operation_alerts = [row for row in alerts_fx["alerts"] if (row.get("remedy") or {}).get("operation")]
    assert operation_alerts, "alerts.json fixture must include an alert carrying remedy.operation"
    fixture_op = operation_alerts[0]["remedy"]["operation"]
    assert isinstance(fixture_op.get("family"), str) and fixture_op["family"].strip()
    assert isinstance(fixture_op.get("payload"), dict)
    assert isinstance(fixture_op.get("label"), str) and fixture_op["label"].strip()

    models_fx = _load_gui_fixture("models.json")
    catalog_models = (models_fx.get("catalog") or {}).get("models") or []
    measured_slugs = set((models_fx.get("measurements") or {}).keys())
    assert any(m.get("slug") in measured_slugs for m in catalog_models), (
        "models.json catalog should include a measured model"
    )
    assert any(m.get("slug") not in measured_slugs for m in catalog_models), (
        "models.json catalog should include an unmeasured model"
    )

    decisions_model_src = (UI_ROOT / "models" / "decisions.js").read_text(encoding="utf-8")
    for family, title_key, _ in part5_families:
        assert f'"{family}": "{title_key}"' in decisions_model_src, (
            f"models/decisions.js missing DECISION_FAMILY_TITLE_KEYS entry for '{family}'"
        )
    for required in (
        "QUOTA_SPENDING_FAMILIES",
        "export function isQuotaSpendingOperation(",
        "export function extractQuotaPreviewSummary(",
        "export function buildModelsSyncPayload(",
        "export function buildModelsMeasurePayload(",
        "export function buildModelsProbePayload(",
        "export function buildModelsResearchPayload(",
        "export function buildModelsEvidencePayload(",
        "export function buildModelsSetupPayload(",
        "export function buildModelsProposePayload(",
        "export function buildRemediationsReplanPayload(",
        "export function buildExecutionStartPayload(",
        "export function buildEngineRestartPayload(",
        "export function buildEngineStopPayload(",
        "export function extractDecisionJobId(",
    ):
        assert required in decisions_model_src, f"models/decisions.js missing '{required}'"

    models_model_src = (UI_ROOT / "models" / "models.js").read_text(encoding="utf-8")
    for required in (
        "export function collectSelectableCatalogueModels(",
        "export function selectDefaultUnmeasuredModels(",
        "export function collectResearchModelLines(",
    ):
        assert required in models_model_src, f"models/models.js missing '{required}'"

    run_model_src = (UI_ROOT / "models" / "run.js").read_text(encoding="utf-8")
    for required in (
        'remediationSafe: "remediation_safe"',
        "export function extractRunExecutionApproval(",
        "export function isRejectedRemediationFinding(",
        "export function countRejectedRemediationFindings(",
        "export function hasRejectedRemediations(",
        "export function hasActiveRunApproval(",
        "export function canStartRunExecution(",
    ):
        assert required in run_model_src, f"models/run.js missing '{required}'"

    job_detail_model_src = (UI_ROOT / "models" / "job-detail.js").read_text(encoding="utf-8")
    for required in (
        "ACTIVE_EXECUTION_JOB_STATES",
        "export function isActiveExecutionJob(",
    ):
        assert required in job_detail_model_src, f"models/job-detail.js missing '{required}'"

    dialog_src = (UI_ROOT / "components" / "decision-dialog.js").read_text(encoding="utf-8")
    assert "preview.title" not in dialog_src
    for required in (
        "renderQuotaSpendBox",
        "agm-decision-quota-box",
        "decisions.quotaBoxTitle",
        "decisions.quotaModelsLabel",
        "decisions.quotaCallsLabel",
        "decisions.quotaPoolsLabel",
        "isQuotaSpendingOperation",
        "extractQuotaPreviewSummary",
        "DECISION_FAMILIES.ENGINE_STOP",
        "DECISION_FAMILIES.ENGINE_RESTART",
        "export function openModelSyncDialog(",
        "export function openModelMeasureDialog(",
        "export function openModelProbeDialog(",
        "export function openModelResearchDialog(",
        "selectDefaultUnmeasuredModels",
    ):
        assert required in dialog_src, f"components/decision-dialog.js missing '{required}'"

    models_screen_src = (UI_ROOT / "screens" / "models.js").read_text(encoding="utf-8")
    for required in (
        "renderModelOperationsSection",
        "agm-model-ops-card",
        "models.operationsHeading",
        "openModelSyncDialog",
        "openModelMeasureDialog",
        "openModelProbeDialog",
        "openModelResearchDialog",
        "DECISION_FAMILIES.MODELS_EVIDENCE",
        "DECISION_FAMILIES.MODELS_SETUP",
        "DECISION_FAMILIES.MODELS_PROPOSE",
        "collectSelectableCatalogueModels",
        "selectDefaultUnmeasuredModels",
        "collectResearchModelLines",
        "models.opSync",
        "models.opMeasure",
        "models.opProbe",
        "models.opResearch",
        "models.opEvidence",
        "models.opSetup",
        "models.opPropose",
    ):
        assert required in models_screen_src, f"screens/models.js missing '{required}'"

    run_detail_src = (UI_ROOT / "screens" / "run-detail.js").read_text(encoding="utf-8")
    for required in (
        "DECISION_FAMILIES.REMEDIATIONS_REPLAN",
        "DECISION_FAMILIES.EXECUTION_START",
        "buildRemediationsReplanPayload",
        "buildExecutionStartPayload",
        "hasRejectedRemediations",
        "canStartRunExecution",
        "isActiveExecutionJob",
        "runDetail.replanRemediations",
        "runDetail.startExecution",
        "openReplanRemediations",
        "openStartExecution",
    ):
        assert required in run_detail_src, f"screens/run-detail.js missing '{required}'"

    engine_screen_src = (UI_ROOT / "screens" / "engine.js").read_text(encoding="utf-8")
    for required in (
        "DECISION_FAMILIES.ENGINE_RESTART",
        "DECISION_FAMILIES.ENGINE_STOP",
        "buildEngineRestartPayload",
        "buildEngineStopPayload",
        "engine.actionRestart",
        "engine.actionStop",
        'kind: "danger"',
        "onEngineRestarting",
        "onEngineStopped",
        "agm-engine-control-actions",
    ):
        assert required in engine_screen_src, f"screens/engine.js missing '{required}'"

    shell_src = (UI_ROOT / "screens" / "shell.js").read_text(encoding="utf-8")
    for required in (
        "DECISION_FAMILIES.ENGINE_RESTART",
        "DECISION_FAMILIES.ENGINE_STOP",
        "onEngineRestarting",
        "onEngineStopped",
    ):
        assert required in shell_src, f"screens/shell.js missing '{required}'"

    app_src = (UI_ROOT / "app.js").read_text(encoding="utf-8")
    for required in (
        "mountEngineRestarting",
        "mountEngineStopped",
        "engine.restartingScreenTitle",
        "engine.stoppedScreenTitle",
        "engine.stoppedStartCommand",
        "engine.stoppedShortcutStep",
        "getAuthState",
        "mountSignIn",
        "agm-engine-lifecycle-card",
        "agm-engine-stopped-box",
    ):
        assert required in app_src, f"app.js missing '{required}'"

    tr = _read_catalog("tr")
    en = _read_catalog("en")
    for family, title_key, action_key in part5_families:
        assert tr.get(title_key, "").strip(), f"Missing tr.json title for family '{family}'"
        assert en.get(title_key, "").strip(), f"Missing en.json title for family '{family}'"
        assert tr.get(action_key, "").strip(), f"Missing tr.json action label for family '{family}'"
        assert en.get(action_key, "").strip(), f"Missing en.json action label for family '{family}'"

    assert tr["models.operationsHeading"] == "İşlemler"
    assert en["models.operationsHeading"] == "Operations"
    assert tr["decisions.quotaBoxTitle"] == "Bu işlem kota harcar"
    assert tr["runDetail.replanRemediations"] == "Reddedilen düzeltmeleri yeniden planla"
    assert tr["runDetail.startExecution"] == "Düzeltmeyi başlat"
    assert tr["engine.actionRestart"] == "Engine'i yeniden başlat"
    assert tr["engine.actionStop"] == "Engine'i durdur"
    assert tr["engine.restartingScreenTitle"] == "Engine yeniden başlıyor…"
    assert "AGI Maestro" in tr["engine.stoppedShortcutStep"]
    assert "AGI Maestro" in en["engine.stoppedShortcutStep"]
    assert tr["engine.stoppedStartCommand"] == "agimaestro engine start"
    assert en["engine.stoppedStartCommand"] == "agimaestro engine start"

    css_src = (UI_ROOT / "styles" / "components.css").read_text(encoding="utf-8")
    for selector in (
        ".agm-model-ops-card",
        ".agm-model-ops-actions",
        ".agm-engine-control-actions",
        ".agm-decision-quota-box",
        ".agm-model-picker-list",
        ".agm-model-picker-item",
        ".agm-engine-lifecycle-card",
        ".agm-engine-stopped-box",
    ):
        assert selector in css_src, f"styles/components.css missing '{selector}'"

    design_doc = (REPO_ROOT / "docs" / "gui-design.md").read_text(encoding="utf-8")
    for required in (
        "models.sync",
        "models.measure",
        "models.probe",
        "models.research",
        "models.evidence",
        "models.setup",
        "models.propose",
        "remediations.replan",
        "execution.start",
        "engine.restart",
        "engine.stop",
        "Bu işlem kota harcar",
        "Reddedilen düzeltmeleri yeniden planla",
        "Düzeltmeyi başlat",
        "Engine'i yeniden başlat",
        "Engine'i durdur",
        "Engine yeniden başlıyor…",
        "agimaestro engine start",
    ):
        assert required in design_doc, f"docs/gui-design.md missing '{required}'"


def test_phase9_part6a_offmachine_downloads_installs_and_integrations() -> None:
    part6a_families = (
        ("tools.pull", "decisions.family.toolsPull", "decisions.actionToolsPull"),
        ("embeddings.set", "decisions.family.embeddingsSet", "decisions.actionEmbeddingsSet"),
        ("engine.install", "decisions.family.engineInstall", "decisions.actionEngineInstall"),
        ("engine.uninstall", "decisions.family.engineUninstall", "decisions.actionEngineUninstall"),
        ("mcp.register", "decisions.family.mcpRegister", "decisions.actionMcpRegister"),
        ("mcp.revoke", "decisions.family.mcpRevoke", "decisions.actionMcpRevoke"),
    )

    previews_fx = _load_gui_fixture("offmachine-previews.json")
    previews_map = previews_fx.get("previews")
    assert isinstance(previews_map, dict), "offmachine-previews.json must contain a 'previews' object"
    expected_families = {family for family, _, _ in part6a_families}
    assert set(previews_map.keys()) == expected_families, (
        f"offmachine-previews.json families mismatch: got={sorted(previews_map.keys())}, "
        f"expected={sorted(expected_families)}"
    )
    for family, preview in previews_map.items():
        assert isinstance(preview, dict), f"Preview for '{family}' must be an object"
        assert preview.get("family") == family
        assert preview.get("class") == "offmachine", f"'{family}' preview must have class 'offmachine'"
        assert preview.get("critical") is True, f"'{family}' preview must have critical=True"
        assert isinstance(preview.get("items"), list) and preview["items"], (
            f"'{family}' preview must contain at least one item"
        )
        assert isinstance(preview.get("warnings"), list)
        assert isinstance(preview.get("preview_token"), str) and preview["preview_token"].strip()
        assert isinstance(preview.get("expires_at"), str) and preview["expires_at"].strip()
        _verify_model_keys(
            "decisions.js",
            "DECISION_PREVIEW_KEYS",
            {
                "root": preview,
                "item": preview["items"][0],
            },
        )
        serialized = json.dumps(preview)
        assert "agm_" not in serialized, f"Preview for '{family}' must never include a bearer token"

    tools_pull_items = previews_map["tools.pull"]["items"]
    assert any(item.get("kind") == "image" for item in tools_pull_items)
    assert any(item.get("kind") == "asset" for item in tools_pull_items)
    assert any(item.get("kind") == "skipped" for item in tools_pull_items)

    mcp_fx = _load_gui_fixture("mcp-clients.json")
    assert isinstance(mcp_fx.get("clients"), list) and mcp_fx["clients"]
    for row in mcp_fx["clients"]:
        assert "token" not in row and "token_hash" not in row, (
            "mcp-clients.json fixture must never contain token or token_hash"
        )
    _verify_model_keys(
        "integrations.js",
        "MCP_CLIENTS_KEYS",
        {
            "root": mcp_fx,
            "client": mcp_fx["clients"][0],
        },
    )
    _verify_model_keys(
        "integrations.js",
        "EMBEDDINGS_KEYS",
        {
            "root": STATUS_DOCUMENT_FIXTURE["embeddings"],
            "remote": STATUS_DOCUMENT_FIXTURE["embeddings"]["remote"],
        },
    )

    api_src = (UI_ROOT / "api.js").read_text(encoding="utf-8")
    assert "/api/v1/mcp/clients" in api_src
    assert "export function getMcpClients(" in api_src

    decisions_model_src = (UI_ROOT / "models" / "decisions.js").read_text(encoding="utf-8")
    for family, title_key, _ in part6a_families:
        assert f'"{family}": "{title_key}"' in decisions_model_src, (
            f"models/decisions.js missing DECISION_FAMILY_TITLE_KEYS entry for '{family}'"
        )
    for required in (
        "export function extractOffmachineDownloadsSummary(",
        "export function buildToolsPullPayload(",
        "export function buildEmbeddingsSetPayload(",
        "export function buildEngineInstallPayload(",
        "export function buildEngineUninstallPayload(",
        "export function buildMcpRegisterPayload(",
        "export function buildMcpRevokePayload(",
    ):
        assert required in decisions_model_src, f"models/decisions.js missing '{required}'"

    engine_model_src = (UI_ROOT / "models" / "engine.js").read_text(encoding="utf-8")
    for required in (
        "export function collectMissingToolNames(",
        "export function collectMissingAssets(",
        "export function hasMissingToolsOrAssets(",
    ):
        assert required in engine_model_src, f"models/engine.js missing '{required}'"

    dialog_src = (UI_ROOT / "components" / "decision-dialog.js").read_text(encoding="utf-8")
    assert "preview.title" not in dialog_src
    for required in (
        "extractOffmachineDownloadsSummary",
        "agm-decision-offmachine-downloads",
        "agm-decision-offmachine-total",
        "decisions.offmachineSourceLabel",
        "decisions.offmachineSizeLabel",
        "decisions.offmachineDigestLabel",
        "decisions.offmachineTotalSize",
        "decisions.offmachineSkippedLabel",
        "decisions.offmachineRunsAsJob",
        "DECISION_FAMILIES.TOOLS_PULL",
        "DECISION_FAMILIES.EMBEDDINGS_SET",
        "DECISION_FAMILIES.ENGINE_INSTALL",
        "DECISION_FAMILIES.ENGINE_UNINSTALL",
        "DECISION_FAMILIES.MCP_REGISTER",
        "DECISION_FAMILIES.MCP_REVOKE",
    ):
        assert required in dialog_src, f"components/decision-dialog.js missing '{required}'"

    engine_screen_src = (UI_ROOT / "screens" / "engine.js").read_text(encoding="utf-8")
    for required in (
        "DECISION_FAMILIES.TOOLS_PULL",
        "DECISION_FAMILIES.ENGINE_INSTALL",
        "DECISION_FAMILIES.ENGINE_UNINSTALL",
        "buildToolsPullPayload",
        "buildEngineInstallPayload",
        "buildEngineUninstallPayload",
        "engine.actionPullItem",
        "engine.actionPullAllMissing",
        "engine.actionAutostartInstall",
        "engine.actionAutostartUninstall",
        "engine.autostartShortcutCheckbox",
        "agm-autostart-actions",
    ):
        assert required in engine_screen_src, f"screens/engine.js missing '{required}'"

    settings_screen_src = (UI_ROOT / "screens" / "settings.js").read_text(encoding="utf-8")
    for required in (
        "renderIntegrationsSection",
        "getMcpClients",
        "getStatus",
        "mapMcpClientsDocument",
        "mapEmbeddingsDocument",
        "DECISION_FAMILIES.MCP_REGISTER",
        "DECISION_FAMILIES.MCP_REVOKE",
        "DECISION_FAMILIES.EMBEDDINGS_SET",
        "buildMcpRegisterPayload",
        "buildMcpRevokePayload",
        "buildEmbeddingsSetPayload",
        "settings.integrationsHeading",
        "settings.mcpRevoke",
        "settings.mcpRegisterButton",
        "settings.embeddingsLocalDownloadNote",
        "agm-integrations-section",
        "agm-mcp-register-form",
        "agm-embeddings-form",
    ):
        assert required in settings_screen_src, f"screens/settings.js missing '{required}'"

    tr = _read_catalog("tr")
    en = _read_catalog("en")
    for family, title_key, action_key in part6a_families:
        assert tr.get(title_key, "").strip(), f"Missing tr.json title for family '{family}'"
        assert en.get(title_key, "").strip(), f"Missing en.json title for family '{family}'"
        assert tr.get(action_key, "").strip(), f"Missing tr.json action label for family '{family}'"
        assert en.get(action_key, "").strip(), f"Missing en.json action label for family '{family}'"

    assert tr["engine.actionPullItem"] == "İndir"
    assert tr["engine.actionPullAllMissing"] == "Eksiklerin hepsini indir"
    assert tr["engine.actionAutostartInstall"] == "Otomatik başlatmayı kur"
    assert tr["engine.actionAutostartUninstall"] == "Kaldır"
    assert tr["engine.autostartShortcutCheckbox"] == "Masaüstü kısayolu da oluştur"
    assert tr["settings.integrationsHeading"] == "Entegrasyonlar"
    assert tr["settings.mcpRevoke"] == "Kaydı iptal et"
    assert tr["settings.mcpRegisterButton"] == "Yeni istemci kaydet"
    assert en["settings.integrationsHeading"] == "Integrations"

    css_src = (UI_ROOT / "styles" / "components.css").read_text(encoding="utf-8")
    for selector in (
        ".agm-decision-offmachine-downloads",
        ".agm-decision-download-row",
        ".agm-decision-offmachine-total",
        ".agm-autostart-actions",
        ".agm-integrations-grid",
        ".agm-mcp-register-form",
        ".agm-embeddings-form",
    ):
        assert selector in css_src, f"styles/components.css missing '{selector}'"

    design_doc = (REPO_ROOT / "docs" / "gui-design.md").read_text(encoding="utf-8")
    for required in (
        "tools.pull",
        "embeddings.set",
        "engine.install",
        "engine.uninstall",
        "mcp.register",
        "mcp.revoke",
        "Eksiklerin hepsini indir",
        "Otomatik başlatmayı kur",
        "Entegrasyonlar",
        "Kaydı iptal et",
        "Yeni istemci kaydet",
    ):
        assert required in design_doc, f"docs/gui-design.md missing '{required}'"


def test_phase9_part6b_repository_code_and_runtime() -> None:
    part6b_offmachine = (
        ("context.set", "decisions.family.contextSet", "decisions.actionContextSet"),
        ("context.remove", "decisions.family.contextRemove", "decisions.actionContextRemove"),
        ("context.check", "decisions.family.contextCheck", "decisions.actionContextCheck"),
        ("runtime.add", "decisions.family.runtimeAdd", "decisions.actionRuntimeAdd"),
        ("runtime.remove", "decisions.family.runtimeRemove", "decisions.actionRuntimeRemove"),
        ("runtime.exposure", "decisions.family.runtimeExposure", "decisions.actionRuntimeExposure"),
        ("bench.run", "decisions.family.benchRun", "decisions.actionBenchRun"),
    )
    part6b_routine = (
        ("runtime.pull", "decisions.family.runtimePull", "decisions.actionRuntimePull"),
        ("schedule.run_all", "decisions.family.scheduleRunAll", "decisions.actionScheduleRunAll"),
        (
            "maintenance.recover",
            "decisions.family.maintenanceRecover",
            "decisions.actionMaintenanceRecover",
        ),
        (
            "maintenance.verify_backup",
            "decisions.family.maintenanceVerifyBackup",
            "decisions.actionMaintenanceVerifyBackup",
        ),
    )

    offmachine_fx = _load_gui_fixture("runtime-previews.json")
    offmachine_map = offmachine_fx.get("previews")
    assert isinstance(offmachine_map, dict), "runtime-previews.json must contain a 'previews' object"
    assert set(offmachine_map.keys()) == {family for family, _, _ in part6b_offmachine}, (
        f"runtime-previews.json families mismatch: got={sorted(offmachine_map.keys())}"
    )
    for family, preview in offmachine_map.items():
        assert isinstance(preview, dict), f"Preview for '{family}' must be an object"
        assert preview.get("family") == family
        assert preview.get("class") == "offmachine", f"'{family}' preview must have class 'offmachine'"
        assert preview.get("critical") is True, f"'{family}' preview must have critical=True"
        assert isinstance(preview.get("items"), list) and preview["items"], (
            f"'{family}' preview must contain at least one item"
        )
        assert isinstance(preview.get("warnings"), list)
        assert isinstance(preview.get("preview_token"), str) and preview["preview_token"].strip()
        assert isinstance(preview.get("expires_at"), str) and preview["expires_at"].strip()
        _verify_model_keys(
            "decisions.js",
            "DECISION_PREVIEW_KEYS",
            {
                "root": preview,
                "item": preview["items"][0],
            },
        )
        assert "agm_" not in json.dumps(preview), f"Preview for '{family}' must never include a bearer token"

    routine_fx = _load_gui_fixture("routine-previews.json")
    routine_map = routine_fx.get("previews")
    assert isinstance(routine_map, dict), "routine-previews.json must contain a 'previews' object"
    assert set(routine_map.keys()) == {family for family, _, _ in part6b_routine}, (
        f"routine-previews.json families mismatch: got={sorted(routine_map.keys())}"
    )
    for family, preview in routine_map.items():
        assert isinstance(preview, dict), f"Preview for '{family}' must be an object"
        assert preview.get("family") == family
        assert preview.get("class") == "routine", f"'{family}' preview must have class 'routine'"
        assert preview.get("critical") is False, f"'{family}' preview must have critical=False"
        assert isinstance(preview.get("items"), list) and preview["items"]
        assert isinstance(preview.get("preview_token"), str) and preview["preview_token"].strip()
        _verify_model_keys(
            "decisions.js",
            "DECISION_PREVIEW_KEYS",
            {
                "root": preview,
                "item": preview["items"][0],
            },
        )

    # A `command:` source is flagged as a command that runs on this computer, with its exact argv.
    add_host_items = [
        item for item in offmachine_map["runtime.add"]["items"] if item.get("runs_on_host") is True
    ]
    assert add_host_items, "runtime.add preview must flag its command source with runs_on_host"
    assert add_host_items[0]["detail"] == "tail -n 200 /var/log/alpha/app.log"
    assert any(
        item.get("runs_on_host") is True for item in routine_map["runtime.pull"]["items"]
    ), "runtime.pull preview must flag the command source it runs on this computer"

    # The context preview names every field and never an environment value.
    context_items = offmachine_map["context.set"]["items"]
    context_kinds = {item.get("kind") for item in context_items}
    assert {"field", "env", "image"} <= context_kinds
    env_items = [item for item in context_items if item.get("kind") == "env"]
    assert env_items and env_items[0]["detail"] == "value never shown"
    assert "APP_ENV=sandbox" not in json.dumps(offmachine_fx)

    sources_fx = _load_gui_fixture("runtime-sources.json")
    assert isinstance(sources_fx.get("sources"), list) and sources_fx["sources"]
    assert sources_fx.get("runtime_exposure") in ("none", "local", "all")
    _verify_model_keys(
        "projects.js",
        "RUNTIME_SOURCES_KEYS",
        {
            "root": sources_fx,
            "source": sources_fx["sources"][0],
        },
    )

    decisions_model_src = (UI_ROOT / "models" / "decisions.js").read_text(encoding="utf-8")
    family_constants = {
        "context.set": "CONTEXT_SET",
        "context.remove": "CONTEXT_REMOVE",
        "context.check": "CONTEXT_CHECK",
        "runtime.add": "RUNTIME_ADD",
        "runtime.remove": "RUNTIME_REMOVE",
        "runtime.exposure": "RUNTIME_EXPOSURE",
        "runtime.pull": "RUNTIME_PULL",
        "bench.run": "BENCH_RUN",
        "schedule.run_all": "SCHEDULE_RUN_ALL",
        "maintenance.recover": "MAINTENANCE_RECOVER",
        "maintenance.verify_backup": "MAINTENANCE_VERIFY_BACKUP",
    }
    for family, const_name in family_constants.items():
        assert f'{const_name}: "{family}",' in decisions_model_src, (
            f"models/decisions.js missing DECISION_FAMILIES.{const_name}"
        )
        assert f'"{family}": "decisions.family.' in decisions_model_src, (
            f"models/decisions.js missing DECISION_FAMILY_TITLE_KEYS entry for '{family}'"
        )
    for required in (
        "export const CONTEXT_MODES =",
        "export const RUNTIME_SOURCE_KINDS =",
        "export const RUNTIME_EXPOSURES =",
        "export const RUNTIME_EXPOSURE_LABEL_KEYS =",
        "export const ENV_NAME_RE =",
        "export function buildContextSetPayload(",
        "export function buildContextRemovePayload(",
        "export function buildContextCheckPayload(",
        "export function buildRuntimeAddPayload(",
        "export function buildRuntimeRemovePayload(",
        "export function buildRuntimeExposurePayload(",
        "export function buildRuntimePullPayload(",
        "export function buildBenchRunPayload(",
        "export function buildScheduleRunAllPayload(",
        "export function buildMaintenanceRecoverPayload(",
        "export function buildMaintenanceVerifyBackupPayload(",
        "export function buildRuntimeSourceSpec(",
        "export function parseContextEnvLines(",
        "export function isHostCommandPreviewItem(",
        "runsOnHost: Boolean(obj.runs_on_host)",
        "clean.ready_path",
        "clean.start_timeout",
        "payload.benchmarks",
        'exposure: RUNTIME_EXPOSURES.includes(clean) ? clean : "none",',
        "payload.id",
    ):
        assert required in decisions_model_src, f"models/decisions.js missing '{required}'"

    projects_model_src = (UI_ROOT / "models" / "projects.js").read_text(encoding="utf-8")
    for required in (
        "export const RUNTIME_SOURCES_KEYS =",
        "export const RUNTIME_SOURCE_KIND_LABEL_KEYS =",
        "export function mapRuntimeSourcesDocument(",
        "export function runtimeSourceKindLabelKey(",
        "export function runtimeSourceTarget(",
    ):
        assert required in projects_model_src, f"models/projects.js missing '{required}'"

    dialog_src = (UI_ROOT / "components" / "decision-dialog.js").read_text(encoding="utf-8")
    for required in (
        "isHostCommandPreviewItem",
        "agm-decision-item--host",
        "agm-decision-host-note",
        "agm-decision-host-row",
        "decisions.hostCommandNote",
        "RUNTIME_EXPOSURE_LABEL_KEYS",
        "decisions.actionRuntimeExposureTo",
        "DECISION_FAMILIES.CONTEXT_SET",
        "DECISION_FAMILIES.CONTEXT_REMOVE",
        "DECISION_FAMILIES.CONTEXT_CHECK",
        "DECISION_FAMILIES.RUNTIME_ADD",
        "DECISION_FAMILIES.RUNTIME_REMOVE",
        "DECISION_FAMILIES.RUNTIME_EXPOSURE",
        "DECISION_FAMILIES.RUNTIME_PULL",
        "DECISION_FAMILIES.BENCH_RUN",
        "DECISION_FAMILIES.SCHEDULE_RUN_ALL",
        "DECISION_FAMILIES.MAINTENANCE_RECOVER",
        "DECISION_FAMILIES.MAINTENANCE_VERIFY_BACKUP",
    ):
        assert required in dialog_src, f"components/decision-dialog.js missing '{required}'"

    runtime_screen_src = (UI_ROOT / "screens" / "project-runtime.js").read_text(encoding="utf-8")
    for required in (
        "export function renderRuntimeEnvironmentCard(",
        "export function openContextSetDialog(",
        "export function openRuntimeAddDialog(",
        "export function openBenchRunDialog(",
        "DECISION_FAMILIES.CONTEXT_SET",
        "DECISION_FAMILIES.RUNTIME_ADD",
        "DECISION_FAMILIES.BENCH_RUN",
        "buildContextSetPayload",
        "buildRuntimeAddPayload",
        "buildRuntimeSourceSpec",
        "buildBenchRunPayload",
        "parseContextEnvLines",
        "RUNTIME_EXPOSURES",
        "RUNTIME_SOURCE_KINDS",
        "CONTEXT_MODES",
        "projectDetail.runtimeCardHeading",
        "projectDetail.runtimeEdit",
        "projectDetail.runtimeRemove",
        "projectDetail.runtimeCheck",
        "projectDetail.runtimeAddSource",
        "projectDetail.runtimeSourcesUnavailableBody",
        "projectDetail.runtimePullNow",
        "projectDetail.runtimeBenchRun",
        "projectDetail.runtimeAddHostNote",
        "projectDetail.contextFormTitle",
        "projectDetail.benchRunTitle",
        "agm-runtime-card",
        "agm-runtime-block",
        "agm-runtime-actions",
        "agm-runtime-env-names",
        "agm-runtime-exposure-form",
        "agm-runtime-add-form",
        "agm-context-form",
        "agm-bench-run-form",
        "environment.map((item) => item.key)",
    ):
        assert required in runtime_screen_src, f"screens/project-runtime.js missing '{required}'"
    assert "item.value" not in runtime_screen_src, (
        "screens/project-runtime.js must never read an environment value"
    )
    assert "localStorage" not in runtime_screen_src and "sessionStorage" not in runtime_screen_src, (
        "screens/project-runtime.js must never store the password or a secret"
    )

    project_detail_src = (UI_ROOT / "screens" / "project-detail.js").read_text(encoding="utf-8")
    for required in (
        "renderRuntimeEnvironmentCard",
        "openContextSetDialog",
        "openRuntimeAddDialog",
        "openBenchRunDialog",
        "mapRuntimeSourcesDocument",
        "DECISION_FAMILIES.CONTEXT_REMOVE",
        "DECISION_FAMILIES.CONTEXT_CHECK",
        "DECISION_FAMILIES.RUNTIME_REMOVE",
        "DECISION_FAMILIES.RUNTIME_PULL",
        "DECISION_FAMILIES.RUNTIME_EXPOSURE",
        "buildContextRemovePayload",
        "buildContextCheckPayload",
        "buildRuntimeRemovePayload",
        "buildRuntimePullPayload",
        "buildRuntimeExposurePayload",
        "runtimeEnvironmentHandlers",
    ):
        assert required in project_detail_src, f"screens/project-detail.js missing '{required}'"

    engine_screen_src = (UI_ROOT / "screens" / "engine.js").read_text(encoding="utf-8")
    for required in (
        "DECISION_FAMILIES.SCHEDULE_RUN_ALL",
        "DECISION_FAMILIES.MAINTENANCE_RECOVER",
        "DECISION_FAMILIES.MAINTENANCE_VERIFY_BACKUP",
        "buildScheduleRunAllPayload",
        "buildMaintenanceRecoverPayload",
        "buildMaintenanceVerifyBackupPayload",
        "engine.actionRunAllSchedules",
        "engine.actionRecover",
        "engine.actionVerifyBackup",
    ):
        assert required in engine_screen_src, f"screens/engine.js missing '{required}'"

    tr = _read_catalog("tr")
    en = _read_catalog("en")
    for family, title_key, action_key in part6b_offmachine + part6b_routine:
        assert tr.get(title_key, "").strip(), f"Missing tr.json title for family '{family}'"
        assert en.get(title_key, "").strip(), f"Missing en.json title for family '{family}'"
        assert tr.get(action_key, "").strip(), f"Missing tr.json action label for family '{family}'"
        assert en.get(action_key, "").strip(), f"Missing en.json action label for family '{family}'"

    assert tr["projectDetail.runtimeCardHeading"] == "Çalışma ortamı"
    assert en["projectDetail.runtimeCardHeading"] == "Working environment"
    assert tr["projectDetail.runtimeEdit"] == "Düzenle"
    assert tr["projectDetail.runtimeRemove"] == "Kaldır"
    assert tr["projectDetail.runtimeCheck"] == "Uygulamayı yalıtılmış ortamda dene"
    assert tr["projectDetail.runtimeAddSource"] == "Kaynak ekle"
    assert tr["projectDetail.runtimePullNow"] == "Şimdi çek"
    assert tr["projectDetail.runtimeBenchRun"] == "Ölç"
    assert tr["projectDetail.runtimeAddHostNote"] == "Bu komut bilgisayarınızda çalışır"
    assert tr["engine.actionRunAllSchedules"] == "Bütün zamanlamaları şimdi çalıştır"
    assert tr["engine.actionRecover"] == "Kurtarma"
    assert tr["engine.actionVerifyBackup"] == "Yedeği doğrula"
    assert en["engine.actionRunAllSchedules"] == "Run every schedule now"
    assert en["engine.actionRecover"] == "Recovery"
    assert en["engine.actionVerifyBackup"] == "Verify backup"
    assert tr["decisions.hostCommandNote"].strip()
    assert en["decisions.hostCommandNote"].strip()

    css_src = (UI_ROOT / "styles" / "components.css").read_text(encoding="utf-8")
    for selector in (
        ".agm-runtime-card",
        ".agm-runtime-block",
        ".agm-runtime-block-head",
        ".agm-runtime-actions",
        ".agm-runtime-env-names",
        ".agm-runtime-exposure-form",
        ".agm-runtime-host-note",
        ".agm-context-form",
        ".agm-runtime-add-form",
        ".agm-bench-run-form",
        ".agm-bench-run-list",
        ".agm-bench-run-item",
        ".agm-decision-item--host",
        ".agm-decision-host-note",
        ".agm-decision-host-row",
    ):
        assert selector in css_src, f"styles/components.css missing '{selector}'"

    design_doc = (REPO_ROOT / "docs" / "gui-design.md").read_text(encoding="utf-8")
    for required in (
        "context.set",
        "context.remove",
        "context.check",
        "runtime.add",
        "runtime.remove",
        "runtime.exposure",
        "runtime.pull",
        "bench.run",
        "schedule.run_all",
        "maintenance.recover",
        "maintenance.verify_backup",
        "Çalışma ortamı",
        "Düzenle",
        "Uygulamayı yalıtılmış ortamda dene",
        "Kaynak ekle",
        "Şimdi çek",
        "Ölç",
        "Bütün zamanlamaları şimdi çalıştır",
        "Kurtarma",
        "Yedeği doğrula",
        "Bu komut bilgisayarınızda çalışır",
        "runs_on_host",
    ):
        assert required in design_doc, f"docs/gui-design.md missing '{required}'"


def test_phase9_part6c_offmachine_sends_and_credentials() -> None:
    part6c_families = (
        ("report.upload", "decisions.family.reportUpload", "decisions.actionReportUpload"),
        ("advisories.export", "decisions.family.advisoriesExport", "decisions.actionAdvisoriesExport"),
        ("notify.webhook_set", "decisions.family.notifyWebhookSet", "decisions.actionNotifyWebhookSet"),
        ("notify.webhook_remove", "decisions.family.notifyWebhookRemove", "decisions.actionNotifyWebhookRemove"),
        ("engine.rotate_token", "decisions.family.engineRotateToken", "decisions.actionEngineRotateToken"),
    )

    previews_fx = _load_gui_fixture("send-previews.json")
    previews_map = previews_fx.get("previews")
    assert isinstance(previews_map, dict), "send-previews.json must contain a 'previews' object"
    assert set(previews_map.keys()) == {family for family, _, _ in part6c_families}, (
        f"send-previews.json families mismatch: got={sorted(previews_map.keys())}"
    )
    for family, preview in previews_map.items():
        assert isinstance(preview, dict), f"Preview for '{family}' must be an object"
        assert preview.get("family") == family
        assert preview.get("class") == "offmachine", f"'{family}' preview must have class 'offmachine'"
        assert preview.get("critical") is True, f"'{family}' preview must have critical=True"
        assert isinstance(preview.get("items"), list) and preview["items"], (
            f"'{family}' preview must contain at least one item"
        )
        assert isinstance(preview.get("warnings"), list)
        assert isinstance(preview.get("preview_token"), str) and preview["preview_token"].strip()
        assert isinstance(preview.get("expires_at"), str) and preview["expires_at"].strip()
        _verify_model_keys(
            "decisions.js",
            "DECISION_PREVIEW_KEYS",
            {
                "root": preview,
                "item": preview["items"][0],
            },
        )
        serialized = json.dumps(preview)
        assert "agm_" not in serialized, f"Preview for '{family}' must never include a bearer token"
        assert "secret=" not in serialized, f"Preview for '{family}' must never include a secret"

    # report.upload names what leaves the machine and to whom: repository, ref, commit, the SARIF counts and the files
    # it names, the destination, the repository's visibility, and the credential by name only.
    upload_items = previews_map["report.upload"]["items"]
    upload_kinds = {item.get("kind") for item in upload_items}
    assert {"destination", "repository", "ref", "commit", "visibility", "sarif", "credential"} <= upload_kinds, (
        f"report.upload preview must name every part of the send, got kinds={sorted(upload_kinds)}"
    )
    upload_repository = next(item for item in upload_items if item.get("kind") == "repository")
    assert upload_repository["detail"] == "acme/alpha"
    upload_ref = next(item for item in upload_items if item.get("kind") == "ref")
    assert upload_ref["detail"].startswith("refs/heads/")
    upload_commit = next(item for item in upload_items if item.get("kind") == "commit")
    assert len(upload_commit["detail"]) >= 12
    upload_sarif = next(item for item in upload_items if item.get("kind") == "sarif")
    assert upload_sarif["results"] == 12
    assert upload_sarif["rules"] == 5
    assert upload_sarif["files"] == 4
    assert isinstance(upload_sarif["paths"], list) and len(upload_sarif["paths"]) == upload_sarif["files"]
    upload_credential = next(item for item in upload_items if item.get("kind") == "credential")
    assert "gh CLI" in upload_credential["detail"]
    assert "never shown" in upload_credential["detail"]
    upload_destination = next(item for item in upload_items if item.get("kind") == "destination")
    assert upload_destination["detail"] == "GitHub code scanning"
    upload_visibility = next(item for item in upload_items if item.get("kind") == "visibility")
    assert upload_visibility["detail"] in ("public", "private", "internal", "unknown")

    # advisories.export names the repository, each issue's title and labels, and skips the already exported ones.
    export_items = previews_map["advisories.export"]["items"]
    export_issue_items = [item for item in export_items if item.get("kind") == "issue"]
    export_skipped_items = [item for item in export_items if item.get("kind") == "skipped"]
    assert export_issue_items, "advisories.export preview must list the issues it opens"
    assert export_skipped_items, "advisories.export preview must list the already exported advisories"
    for item in export_issue_items:
        assert isinstance(item.get("label"), str) and item["label"].strip()
        assert isinstance(item.get("labels"), list) and item["labels"], "every issue must name its labels"
        assert item["labels"][:2] == ["agimaestro", "advisory"], (
            "the labels are `advisories.issue_labels`': the program's own, the kind, then the severity"
        )
        assert item["labels"][2] == item["severity"].lower()
        assert item.get("exported") is False
    for item in export_skipped_items:
        assert item.get("exported") is True
        assert "already exported" in item["detail"]
        assert item["labels"][:2] == ["agimaestro", "advisory"]
    assert any(item.get("kind") == "repository" for item in export_items)
    assert any(item.get("kind") == "visibility" for item in export_items)

    # notify.webhook_set names the host only: the address's path, query and secret never appear.
    webhook_preview = previews_map["notify.webhook_set"]
    webhook_item = next(item for item in webhook_preview["items"] if item.get("kind") == "webhook")
    assert webhook_item["origin"] == "https://hooks.example.com"
    assert webhook_item["format"] == "generic"
    assert webhook_item["detail"] == f"{webhook_item['origin']} ({webhook_item['format']})"
    assert isinstance(webhook_item["events"], list) and webhook_item["events"]
    assert webhook_item["events"] == ["REPORT_READY", "JOB_FAILED"], (
        "the events are the uppercase names `[notifications]` delivers, not lowercase event slugs"
    )
    assert isinstance(webhook_item["payload_fields"], list) and webhook_item["payload_fields"]
    assert webhook_item["payload_fields"] == [
        "event",
        "severity",
        "project",
        "title",
        "ids",
        "link",
        "at",
    ], "the generic body's fields are the ones `notifications.WEBHOOK_FIELDS` names"
    webhook_serialized = json.dumps(webhook_preview)
    assert "hooks.example.com/" not in webhook_serialized, (
        "notify.webhook_set preview must never carry the address's path, query or masked tail"
    )
    # The terminal's webhook has no secret, so neither does the GUI's: no secret item, no secret field.
    assert not any(item.get("kind") == "secret" for item in webhook_preview["items"])

    # notify.webhook_remove names the host that stops receiving events.
    remove_preview = previews_map["notify.webhook_remove"]
    remove_item = next(item for item in remove_preview["items"] if item.get("kind") == "webhook")
    assert remove_item["origin"] == "https://hooks.example.com"
    assert "hooks.example.com/" not in json.dumps(remove_preview)

    # engine.rotate_token names the file the new token is written to, what stops working, and that the GUI is unaffected.
    token_preview = previews_map["engine.rotate_token"]
    token_item = next(item for item in token_preview["items"] if item.get("kind") == "token")
    assert token_item["path"].endswith("engine-token")
    assert isinstance(token_item["clients"], list) and len(token_item["clients"]) >= 2
    assert any("/api/v1" in client for client in token_item["clients"]), (
        "the clients are the HTTP /api/v1 bearer clients"
    )
    assert any("SSE" in client for client in token_item["clients"]), (
        "the clients include the SSE streams the token opens"
    )
    assert not any("MCP" in client for client in token_item["clients"]), (
        "MCP clients authenticate with their own tokens, so they are not in the 'what stops working' list"
    )
    assert any("MCP clients are unaffected" in warning for warning in token_preview["warnings"])
    assert any(item.get("kind") == "session" for item in token_preview["items"])
    assert "agm_" not in json.dumps(token_preview)

    # `GET /api/v1/notifications/webhook`, which the Settings screen reads: the scheme and host only.
    notifications_fx = _load_gui_fixture("notifications.json")
    assert notifications_fx.get("webhook") is True
    assert notifications_fx.get("origin") == "https://hooks.example.com"
    assert isinstance(notifications_fx.get("format"), str) and notifications_fx["format"].strip()
    assert set(notifications_fx) == {"webhook", "origin", "format"}
    _verify_model_keys(
        "integrations.js",
        "NOTIFICATIONS_KEYS",
        {
            "root": notifications_fx,
        },
    )

    # The run's advisories: an E4 finding, and an already exported one carrying its issue_url.
    findings_fx = _load_gui_fixture("findings.json")
    advisory_rows = [row for row in findings_fx["findings"] if row.get("evidence_class") == "E4"]
    assert len(advisory_rows) >= 2, "findings.json must include the run's advisories"
    assert any(row.get("issue_url") for row in advisory_rows), (
        "findings.json must include an already exported advisory"
    )
    assert any(not row.get("issue_url") for row in advisory_rows), (
        "findings.json must include an advisory that was never exported"
    )

    decisions_model_src = (UI_ROOT / "models" / "decisions.js").read_text(encoding="utf-8")
    for family, title_key, action_key in part6c_families:
        assert f'"{family}": "{title_key}"' in decisions_model_src, (
            f"models/decisions.js missing DECISION_FAMILY_TITLE_KEYS entry for '{family}'"
        )
    for required in (
        'REPORT_UPLOAD: "report.upload"',
        'ADVISORIES_EXPORT: "advisories.export"',
        'NOTIFY_WEBHOOK_SET: "notify.webhook_set"',
        'NOTIFY_WEBHOOK_REMOVE: "notify.webhook_remove"',
        'ENGINE_ROTATE_TOKEN: "engine.rotate_token"',
        "export const SEND_PREVIEW_FAMILIES = Object.freeze([",
        "export function isSendPreviewFamily(",
        "export function extractSendPreviewSummary(",
        "export function buildReportUploadPayload(",
        "export function buildAdvisoriesExportPayload(",
        "export function buildNotifyWebhookSetPayload(",
        "export function buildNotifyWebhookRemovePayload(",
        "export function buildEngineRotateTokenPayload(",
        "export function webhookHostLabel(",
        "payload.advisories",
    ):
        assert required in decisions_model_src, f"models/decisions.js missing '{required}'"

    run_model_src = (UI_ROOT / "models" / "run.js").read_text(encoding="utf-8")
    for required in (
        'issueUrl: "issue_url"',
        'advisoryOrigin: "advisory_origin"',
        'ADVISORY_EVIDENCE_CLASS = "E4"',
        "export function isAdvisoryFinding(",
        "export function collectRunAdvisories(",
    ):
        assert required in run_model_src, f"models/run.js missing '{required}'"

    integrations_model_src = (UI_ROOT / "models" / "integrations.js").read_text(encoding="utf-8")
    for required in (
        "export const NOTIFICATIONS_KEYS = Object.freeze({",
        "export function mapNotificationsDocument(",
        "export function webhookOrigin(",
        "WEBHOOK_ORIGIN_RE",
    ):
        assert required in integrations_model_src, f"models/integrations.js missing '{required}'"
    assert "https://" not in integrations_model_src, (
        "models/integrations.js must never carry a literal address; the origin is derived from the document"
    )

    dialog_src = (UI_ROOT / "components" / "decision-dialog.js").read_text(encoding="utf-8")
    assert "preview.title" not in dialog_src
    for required in (
        "renderSendBox(",
        "extractSendPreviewSummary",
        "isSendPreviewFamily",
        "webhookHostLabel",
        "agm-decision-send-box",
        "agm-decision-send-fact",
        "agm-decision-send-sarif",
        "agm-decision-send-issues",
        "agm-decision-send-webhook",
        "agm-decision-send-token",
        "decisions.sendBoxTitle",
        "decisions.sendBoxIntro",
        "decisions.sendSarifCounts",
        "decisions.sendSarifPathsLabel",
        "decisions.sendIssuesLabel",
        "decisions.sendIssueLabelsLabel",
        "decisions.sendIssueExported",
        "decisions.sendWebhookHostLabel",
        "decisions.sendWebhookEventsLabel",
        "decisions.sendWebhookFieldsLabel",
        "decisions.sendTokenPathLabel",
        "decisions.sendTokenClientsLabel",
        "decisions.sendTokenNeverShown",
        "decisions.titleWebhookSet",
        "export function openAdvisoriesExportDialog(",
        "renderAdvisoryOptionsStep(",
        "agm-advisory-checklist",
        "decisions.advisoriesStepIntro",
        "decisions.advisoriesStepEmpty",
        "decisions.advisoriesSelectedCount",
        "decisions.editAdvisorySelection",
        "DECISION_FAMILIES.REPORT_UPLOAD",
        "DECISION_FAMILIES.ADVISORIES_EXPORT",
        "DECISION_FAMILIES.NOTIFY_WEBHOOK_SET",
        "DECISION_FAMILIES.NOTIFY_WEBHOOK_REMOVE",
        "DECISION_FAMILIES.ENGINE_ROTATE_TOKEN",
    ):
        assert required in dialog_src, f"components/decision-dialog.js missing '{required}'"
    assert "renderSendBox(preview, regularItems)" in dialog_src, (
        "components/decision-dialog.js must render the send box from its own renderer"
    )
    assert "renderOffmachineBox(family, preview, regularItems, allWarnings)" in dialog_src, (
        "components/decision-dialog.js must keep the download box for the download families"
    )

    run_src = (UI_ROOT / "screens" / "run-detail.js").read_text(encoding="utf-8")
    for required in (
        "runDetail.uploadSarif",
        "runDetail.exportAdvisories",
        "runDetail.advisoriesLoadError",
        "openAdvisoriesExportDialog",
        "buildReportUploadPayload",
        "collectRunAdvisories",
        "DECISION_FAMILIES.REPORT_UPLOAD",
        "ADVISORY_PAGE_LIMIT",
        "openUploadReport",
        "openExportAdvisories",
    ):
        assert required in run_src, f"screens/run-detail.js missing '{required}'"

    settings_src = (UI_ROOT / "screens" / "settings.js").read_text(encoding="utf-8")
    for required in (
        "renderNotificationsSection",
        "openWebhookSetDialog",
        "mapNotificationsDocument",
        "webhookOrigin",
        "buildNotifyWebhookSetPayload",
        "buildNotifyWebhookRemovePayload",
        "DECISION_FAMILIES.NOTIFY_WEBHOOK_SET",
        "DECISION_FAMILIES.NOTIFY_WEBHOOK_REMOVE",
        "settings.notificationsHeading",
        "settings.webhookHeading",
        "settings.webhookHostLabel",
        "settings.webhookHostNote",
        "settings.webhookSetButton",
        "settings.webhookRemoveButton",
        "settings.webhookFormTitle",
        "settings.webhookFormNote",
        "settings.webhookUrlLabel",
        "settings.webhookUrlInvalid",
        "agm-notifications-section",
        "agm-webhook-host",
        "agm-webhook-form",
        "agm-webhook-note",
        'urlInput.type = "password"',
        'urlInput.autocomplete = "off"',
        "clearInputs()",
        'urlInput.value = ""',
    ):
        assert required in settings_src, f"screens/settings.js missing '{required}'"
    assert "settings.webhookUrlPlaceholder" in settings_src
    assert "console." not in settings_src, "screens/settings.js must never log the address or the secret"

    engine_src = (UI_ROOT / "screens" / "engine.js").read_text(encoding="utf-8")
    for required in (
        "DECISION_FAMILIES.ENGINE_ROTATE_TOKEN",
        "buildEngineRotateTokenPayload",
        "engine.actionRotateToken",
        "engine.tokenBlockHeading",
        "engine.tokenBlockDesc",
        "engine.tokenRotatedNote",
        "agm-engine-token-block",
        "agm-engine-token-actions",
    ):
        assert required in engine_src, f"screens/engine.js missing '{required}'"

    css_src = (UI_ROOT / "styles" / "components.css").read_text(encoding="utf-8")
    for selector in (
        ".agm-decision-send-box",
        ".agm-decision-send-fact",
        ".agm-decision-send-block",
        ".agm-decision-send-counts",
        ".agm-decision-send-list",
        ".agm-decision-send-issue",
        ".agm-decision-send-issue--exported",
        ".agm-decision-send-note",
        ".agm-advisory-checklist",
        ".agm-advisory-check",
        ".agm-advisory-check--exported",
        ".agm-notifications-section",
        ".agm-webhook-host",
        ".agm-webhook-note",
        ".agm-webhook-form",
        ".agm-engine-token-block",
        ".agm-engine-token-actions",
    ):
        assert selector in css_src, f"styles/components.css missing '{selector}'"

    tr = _read_catalog("tr")
    en = _read_catalog("en")
    for family, title_key, action_key in part6c_families:
        assert tr.get(title_key, "").strip(), f"Missing tr.json title for family '{family}'"
        assert en.get(title_key, "").strip(), f"Missing en.json title for family '{family}'"
        assert tr.get(action_key, "").strip(), f"Missing tr.json action label for family '{family}'"
        assert en.get(action_key, "").strip(), f"Missing en.json action label for family '{family}'"

    assert tr["runDetail.uploadSarif"] == "GitHub code scanning'e yükle"
    assert tr["runDetail.exportAdvisories"] == "Tavsiyeleri GitHub issue olarak aç"
    assert tr["settings.webhookSetButton"] == "Webhook'u ayarla"
    assert tr["settings.webhookRemoveButton"] == "Kaldır"
    assert tr["engine.actionRotateToken"] == "Erişim anahtarını yenile"
    assert tr["settings.notificationsHeading"] == "Bildirimler"
    assert en["settings.notificationsHeading"] == "Notifications"
    assert tr["decisions.titleWebhookSet"] == "Webhook'u ayarla: {origin}"
    assert tr["decisions.sendIssueExported"] == "Zaten açıldı"
    assert tr["decisions.editAdvisorySelection"] == "Seçimi düzenle"
    for key in (
        "decisions.sendBoxTitle",
        "decisions.sendBoxIntro",
        "decisions.sendSarifLabel",
        "decisions.sendSarifCounts",
        "decisions.sendSarifPathsLabel",
        "decisions.sendIssuesLabel",
        "decisions.sendIssueLabelsLabel",
        "decisions.sendWebhookLabel",
        "decisions.sendWebhookHostLabel",
        "decisions.sendWebhookEventsLabel",
        "decisions.sendWebhookFieldsLabel",
        "decisions.sendTokenLabel",
        "decisions.sendTokenPathLabel",
        "decisions.sendTokenClientsLabel",
        "decisions.sendTokenNeverShown",
        "decisions.advisoriesStepIntro",
        "decisions.advisoriesStepEmpty",
        "decisions.advisoryCheckLabel",
        "decisions.advisoriesSelectedCount",
        "settings.webhookDesc",
        "settings.webhookConfigured",
        "settings.webhookNone",
        "settings.webhookHostNote",
        "settings.webhookFormIntro",
        "settings.webhookUrlHelp",
        "settings.webhookUrlPlaceholder",
        "settings.webhookUrlInvalid",
        "settings.webhookFormNote",
        "engine.tokenBlockHeading",
        "engine.tokenBlockDesc",
        "engine.tokenRotatedNote",
    ):
        assert tr.get(key, "").strip(), f"Missing tr.json key '{key}'"
        assert en.get(key, "").strip(), f"Missing en.json key '{key}'"

    # No catalog value may carry the webhook's address, its path or a scheme-qualified URL.
    for lang, catalog in (("tr", tr), ("en", en)):
        for key, value in catalog.items():
            assert "hooks.example.com" not in value, f"{lang}.json['{key}'] must not carry a webhook address"
            assert "://" not in value, f"{lang}.json['{key}'] must not carry a scheme-qualified URL"

    design_doc = (REPO_ROOT / "docs" / "gui-design.md").read_text(encoding="utf-8")
    for required in (
        "report.upload",
        "advisories.export",
        "notify.webhook_set",
        "notify.webhook_remove",
        "engine.rotate_token",
        "GitHub code scanning'e yükle",
        "Tavsiyeleri GitHub issue olarak aç",
        "Webhook'u ayarla",
        "API erişim anahtarını (token) yenile",
        "agm-decision-send-box",
        "agm-advisory-checklist",
        "agm-notifications-section",
        "agm-engine-token-block",
        "send-previews.json",
        "notifications.json",
        "scheme and host only",
    ):
        assert required in design_doc, f"docs/gui-design.md missing '{required}'"


def test_the_part6c_guards_are_in_the_helpers() -> None:
    """The guards the screens rely on are in the one place each is built (ADR 0019 §2.1, §2.4).

    The server enforces each of them too, and its tests run them: a webhook address with userinfo is refused, the
    export names the advisories it was given, and only the scheme and host of a webhook leave the server.
    """
    integrations_src = (UI_ROOT / "models" / "integrations.js").read_text(encoding="utf-8")
    decisions_src = (UI_ROOT / "models" / "decisions.js").read_text(encoding="utf-8")
    dialog_src = (UI_ROOT / "components" / "decision-dialog.js").read_text(encoding="utf-8")
    settings_src = (UI_ROOT / "screens" / "settings.js").read_text(encoding="utf-8")

    # `webhookOrigin` is built from the authority without its userinfo, and the form refuses an address that has one.
    assert "function webhookAuthority(" in integrations_src
    assert "export function webhookHasUserinfo(" in integrations_src
    assert "webhookHasUserinfo(" in settings_src
    # The export's payload always names the selected advisories, and an empty selection cannot be submitted.
    builder = decisions_src[decisions_src.index("export function buildAdvisoriesExportPayload("):]
    builder = builder[: builder.index("\n}\n") + 3]
    assert "payload.advisories = ids;" in builder
    assert "nextBtn.disabled = advisorySelection.size === 0;" in dialog_src


def test_phase9_part8_waiting_cards_and_the_card_expiry() -> None:
    """ADR 0020 §1-§4 in the GUI: four modes, the card expiry, a card of an ended turn, and a continuation turn.

    The server enforces every rule here too (the modes' CLI flags, the locked actions, the short wait, the
    continuation turn); these checks hold the front end to the same contract: the settings document's advisor block,
    the card's wire document, the panel's badge and cards, and the two catalogs.
    """
    mode_ids = ("read", "manual", "auto", "full")
    acting_mode_ids = ("manual", "auto", "full")

    # --- The settings document's advisor block (ADR 0020 §1, §4) ---------------
    settings_fx = _load_gui_fixture("settings.json")
    advisor_group = next(group for group in settings_fx["groups"] if group.get("table") == "advisor")
    advisor_block = advisor_group.get("permission")
    assert advisor_block.get("permission_mode") in mode_ids
    assert "auto_edits" not in advisor_block.get("permission_modes_offered", [])
    assert set(advisor_block.get("warnings")) == set(acting_mode_ids)
    assert advisor_block.get("card_expiry") in {"10m", "1h", "24h", "never"}
    assert advisor_block.get("card_expiry") == "never", "the default is never: a card waits for the owner"
    assert advisor_block.get("card_expiry_choices") == ["10m", "1h", "24h", "never"]
    assert "migrated_from" in advisor_block
    by_key = {spec["key"]: spec for spec in advisor_group["settings"]}
    assert by_key["advisor.card_expiry"]["type"] == "choice"
    assert by_key["advisor.card_expiry"]["choices"] == ["10m", "1h", "24h", "never"]
    assert by_key["advisor.card_expiry"]["applies"] == "next_job"

    _verify_model_keys(
        "advisor.js",
        "ADVISOR_PERMISSION_SETTINGS_KEYS",
        {"root": settings_fx, "group": advisor_group, "advisor": advisor_block},
    )

    # --- The card's wire document (ADR 0020 §2-§3) -----------------------------
    permissions_fx = _load_gui_fixture("advisor-permissions.json")
    requests = permissions_fx["requests"]
    for row in requests:
        assert "turn_ended_at" in row
        assert "continuation_turn_id" in row
        assert "locked_reason" in row
    _verify_model_keys(
        "advisor.js",
        "ADVISOR_PERMISSION_REQUEST_KEYS",
        {"root": permissions_fx, "request": requests[0]},
    )

    # --- The conversation's turns name the card a continuation turn ran (ADR 0020 §3) ---
    conversation_fx = _load_gui_fixture("advisor-conversation.json")
    assert any(turn.get("continuation_of") for turn in conversation_fx["turns"]), (
        "the fixture carries a continuation turn, so the panel's badge is exercised"
    )
    _verify_model_keys(
        "advisor.js",
        "ADVISOR_CONVERSATION_KEYS",
        {
            "conversation": conversation_fx,
            "turn": conversation_fx["turns"][0],
            "toolCall": conversation_fx["turns"][0]["tool_calls"][0],
            "screen": conversation_fx["turns"][0]["screen"],
        },
    )

    # --- The model ------------------------------------------------------------
    model_src = (UI_ROOT / "models" / "advisor.js").read_text(encoding="utf-8")
    for required in (
        "export const ADVISOR_CARD_EXPIRY_CHOICES = Object.freeze([",
        "export const ADVISOR_CARD_EXPIRY_LABEL_KEYS = Object.freeze({",
        "export function cardExpiryLabelKey(",
        'cardExpiry: "card_expiry"',
        'cardExpiryChoices: "card_expiry_choices"',
        'migratedFrom: "migrated_from"',
        'turnEndedAt: "turn_ended_at"',
        'continuationTurnId: "continuation_turn_id"',
        'lockedReason: "locked_reason"',
        'continuationOf: "continuation_of"',
        "turnEnded: Boolean(turnEndedAt)",
    ):
        assert required in model_src, f"models/advisor.js missing '{required}'"
    assert "AUTO_EDITS" not in model_src, "the removed mode is gone from the model"
    assert 'AUTO_EDITS: "auto_edits"' not in model_src, "the removed mode is gone from the model"
    assert "advisor.modeWarning.autoEdits" not in model_src

    # --- The panel ------------------------------------------------------------
    panel_src = (UI_ROOT / "components" / "advisor-panel.js").read_text(encoding="utf-8")
    for required in (
        "advisor.continuationBadge",
        "advisor.continuationHint",
        "advisor.permission.lockedReason",
        "advisor.permission.turnEndedNote",
        "agm-advisor-continuation-badge",
        "agm-permission-locked",
        "agm-permission-note--ended",
        "if (!request.turnEnded && !request.lockedReason) {",
        "if (request.lockedReason) {",
        "if (turn.continuationOf) {",
    ):
        assert required in panel_src, f"components/advisor-panel.js missing '{required}'"

    # --- The Settings screen --------------------------------------------------
    settings_src = (UI_ROOT / "screens" / "settings.js").read_text(encoding="utf-8")
    for required in (
        "function renderAdvisorCardExpiryCard(",
        "cardExpiryLabelKey",
        "permissionSettings.cardExpiryChoices",
        "permissionSettings.cardExpiry",
        "permissionSettings.migratedFrom",
        "settings.advisorPermissionModeMigrated",
        "settings.advisorCardExpiryLabel",
        "settings.advisorCardExpiryHelp",
        "settings.advisorCardExpirySave",
        "agm-advisor-card-expiry-form",
        "agm-advisor-mode-migrated",
        'onConfigSet("advisor.card_expiry", value)',
    ):
        assert required in settings_src, f"screens/settings.js missing '{required}'"

    # --- Catalogs -------------------------------------------------------------
    tr = _read_catalog("tr")
    en = _read_catalog("en")
    for key in (
        "advisor.continuationBadge",
        "advisor.continuationHint",
        "advisor.permission.lockedReason",
        "advisor.permission.turnEndedNote",
        "settings.advisorPermissionModeMigrated",
        "settings.advisorCardExpiryLabel",
        "settings.advisorCardExpiryHelp",
        "settings.advisorCardExpirySave",
        "settings.advisorCardExpiry.10m",
        "settings.advisorCardExpiry.1h",
        "settings.advisorCardExpiry.24h",
        "settings.advisorCardExpiry.never",
        "settings.key.advisor.card_expiry",
    ):
        assert tr.get(key, "").strip(), f"Missing tr.json key '{key}'"
        assert en.get(key, "").strip(), f"Missing en.json key '{key}'"
    for key in ("advisor.mode.autoEdits", "advisor.modeWarning.autoEdits"):
        assert key not in tr, f"tr.json still carries the removed '{key}'"
        assert key not in en, f"en.json still carries the removed '{key}'"
    # The Auto warning says what stays locked and that a command's text is matched, not its effects.
    assert "kilitli" in tr["advisor.modeWarning.auto"].lower()
    assert "locked" in en["advisor.modeWarning.auto"].lower()

    # --- Styles ---------------------------------------------------------------
    css_src = (UI_ROOT / "styles" / "components.css").read_text(encoding="utf-8")
    for selector in (
        ".agm-permission-note--ended",
        ".agm-permission-locked",
        ".agm-advisor-continuation-badge",
        ".agm-advisor-mode-migrated",
        ".agm-advisor-card-expiry-form",
    ):
        assert selector in css_src, f"components.css missing '{selector}'"


def test_phase9_part7_advisor_permission_modes_and_cards() -> None:
    """The advisor's permission modes, the workspace and the permission cards (ADR 0019 §3, part 7).

    The server enforces every rule here too (the mode's CLI flags, the workspace's validation, the card's single
    answer, the elevation window); these checks hold the front end to the same contract: the settings document's
    advisor block, the cards' wire document, the panel's badge and cards, and the two stream events.
    """
    mode_ids = ("read", "manual", "auto", "full")
    acting_mode_ids = ("manual", "auto", "full")

    # --- The settings document's advisor block (ADR 0019 §3.1-§3.2) ------------
    settings_fx = _load_gui_fixture("settings.json")
    # The block is the `advisor` group's `permission` (gui_settings._advisor_permission_document).
    advisor_group = next(group for group in settings_fx["groups"] if group.get("table") == "advisor")
    advisor_block = advisor_group.get("permission")
    assert isinstance(advisor_block, dict), "settings.json's advisor group must carry the permission block"
    assert advisor_block.get("permission_mode") in mode_ids
    assert advisor_block.get("permission_mode") == "manual", (
        "the fixture shows an acting mode so the warnings and the badge are exercised"
    )
    assert isinstance(advisor_block.get("workspace"), list)
    assert all(isinstance(item, str) and item.strip() for item in advisor_block["workspace"])
    offered = advisor_block.get("permission_modes_offered")
    assert isinstance(offered, list) and offered, "the document names the modes the backend offers"
    assert set(offered) <= set(mode_ids), f"unknown offered mode in {offered}"
    assert offered[0] == "read", "Read is always offered and comes first"
    warnings = advisor_block.get("warnings")
    assert isinstance(warnings, dict), "the document carries a warning per acting mode"
    assert set(warnings) == set(acting_mode_ids), (
        f"every acting mode carries a warning and Read carries none, got {sorted(warnings)}"
    )

    _verify_model_keys(
        "advisor.js",
        "ADVISOR_PERMISSION_SETTINGS_KEYS",
        {
            "root": settings_fx,
            "group": advisor_group,
            "advisor": advisor_block,
        },
    )

    # --- The cards' wire document (ADR 0019 §3.3) ------------------------------
    permissions_fx = _load_gui_fixture("advisor-permissions.json")
    requests = permissions_fx.get("requests")
    assert isinstance(requests, list) and len(requests) >= 2
    assert permissions_fx.get("count") == len(requests)
    statuses = {row.get("status") for row in requests}
    assert "waiting" in statuses, "the fixture carries a waiting card"
    assert statuses & {"allowed", "denied", "expired"}, (
        "the fixture carries a card answered elsewhere, so the read-only state is exercised"
    )
    for row in requests:
        assert isinstance(row.get("request_id"), str) and row["request_id"].strip()
        assert isinstance(row.get("turn_id"), str) and row["turn_id"].strip()
        assert isinstance(row.get("tool_name"), str) and row["tool_name"].strip()
        assert isinstance(row.get("summary"), str) and row["summary"].strip()
        assert isinstance(row.get("nonce"), str) and row["nonce"].strip(), (
            "the answer route needs the card's nonce, so the card document carries it"
        )
        assert isinstance(row.get("created_at"), str) and row["created_at"].strip()
        # `expires_at` is empty for a card that waits for the owner forever, which is the default `card_expiry`
        # (ADR 0020 §4): the field is always a string, and a card with a limit carries the moment it closes.
        assert isinstance(row.get("expires_at"), str)
        assert "turn_ended_at" in row and "locked_reason" in row and "continuation_turn_id" in row
        assert row.get("status") in {"waiting", "allowed", "denied", "expired"}
    _verify_model_keys(
        "advisor.js",
        "ADVISOR_PERMISSION_REQUEST_KEYS",
        {
            "root": permissions_fx,
            "request": requests[0],
        },
    )

    # The summary is the exact command, or the file and the change: multi-line, never truncated in the document.
    command_card = next(row for row in requests if row["tool_name"] == "Bash")
    assert command_card["summary"].startswith("Run: "), "a command card is the command itself"
    assert "\n" in command_card["summary"], "a command card carries the exact command, line breaks and all"
    edit_card = next(row for row in requests if row["tool_name"] == "Edit")
    assert edit_card["summary"].startswith("Edit src/agi_maestro/ui/api.js:\n"), (
        "an edit card names the file and the change"
    )
    assert "\n  replace:\n" in edit_card["summary"] and "\n  with:\n" in edit_card["summary"]

    # --- The stream events (ADR 0019 §3.3) ------------------------------------
    events_fx = _load_gui_fixture("advisor-permission-events.json")
    events = events_fx.get("events")
    assert isinstance(events, list) and events
    event_names = [frame.get("event") for frame in events]
    assert "permission_request" in event_names, "the panel stream carries permission_request"
    assert "permission_answer" in event_names, "the panel stream carries permission_answer"
    request_frame = next(frame for frame in events if frame["event"] == "permission_request")
    for wire_key in ("request_id", "tool_name", "summary", "expires_at"):
        assert wire_key in request_frame["data"], (
            f"the permission_request event carries '{wire_key}'"
        )
    answer_frame = next(frame for frame in events if frame["event"] == "permission_answer")
    assert answer_frame["data"].get("status") in {"allowed", "denied", "expired"}
    assert "request_id" in answer_frame["data"]

    # --- The state document names the current mode ----------------------------
    advisor_state_fx = _load_gui_fixture("advisor-state.json")
    assert advisor_state_fx.get("permission_mode") in mode_ids, (
        "GET /ui/api/advisor/state names the current permission mode"
    )

    # --- The model ------------------------------------------------------------
    model_src = (UI_ROOT / "models" / "advisor.js").read_text(encoding="utf-8")
    for required in (
        "export const ADVISOR_PERMISSION_MODES = Object.freeze({",
        "export const ADVISOR_PERMISSION_MODE_ORDER = Object.freeze([",
        "export const ADVISOR_PERMISSION_MODE_LABEL_KEYS = Object.freeze({",
        "export const ADVISOR_PERMISSION_MODE_WARNING_KEYS = Object.freeze({",
        "export const ADVISOR_PERMISSION_MODE_TONES = Object.freeze({",
        "export const ADVISOR_PERMISSION_DECISIONS = Object.freeze({",
        "export const ADVISOR_PERMISSION_STATUS_KEYS = Object.freeze({",
        "export const ADVISOR_PERMISSION_SETTINGS_KEYS = Object.freeze({",
        "export const ADVISOR_PERMISSION_REQUEST_KEYS = Object.freeze({",
        "export const ADVISOR_PERMISSION_SUMMARY_PREVIEW_LINES =",
        "export function normalizePermissionMode(",
        "export function isActingPermissionMode(",
        "export function permissionModeLabelKey(",
        "export function permissionModeWarningKey(",
        "export function permissionModeTone(",
        "export function permissionRequestStatusKey(",
        "export function permissionRequestStatusTone(",
        "export function mapAdvisorPermissionSettings(",
        "export function mapAdvisorPermissionRequest(",
        "export function mapAdvisorPermissionRequests(",
        "export function buildAdvisorPermissionAnswerPayload(",
        'permissionMode: "permission_mode"',
        'ALLOW_ONCE: "allow_once"',
        'ALLOW_TURN: "allow_turn"',
        'DENY: "deny"',
    ):
        assert required in model_src, f"models/advisor.js missing '{required}'"

    # Read is neutral, the acting modes warn, Full is the danger tone.
    tones_block = re.search(
        r"export\s+const\s+ADVISOR_PERMISSION_MODE_TONES\s*=\s*Object\.freeze\(\{(.*?)\r?\n\}\);",
        model_src,
        re.DOTALL,
    )
    assert tones_block is not None, "ADVISOR_PERMISSION_MODE_TONES declaration not found"
    tones = {m.group(1): m.group(3) for m in _JS_STRING_PROP_RE.finditer(tones_block.group(1))}
    assert tones == {
        "read": "neutral",
        "manual": "warning",
        "auto": "warning",
        "full": "danger",
    }, f"unexpected mode tones: {tones}"

    # The stream mapper turns both events into typed frames.
    assert 'if (name === "permission_request")' in model_src
    assert 'if (name === "permission_answer")' in model_src
    assert 'type: "permission_request"' in model_src
    assert 'type: "permission_answer"' in model_src

    # --- api.js ---------------------------------------------------------------
    api_src = (UI_ROOT / "api.js").read_text(encoding="utf-8")
    for required in (
        "export function getAdvisorPermissions(",
        "export function answerAdvisorPermission(",
        "/ui/api/advisor/permissions",
        "/answer",
        "body.password = options.password",
    ):
        assert required in api_src, f"api.js missing '{required}'"
    assert "`/ui/api/advisor/permissions${query}`" in api_src
    assert "encodeURIComponent(requestId)" in api_src

    # --- The panel ------------------------------------------------------------
    panel_src = (UI_ROOT / "components" / "advisor-panel.js").read_text(encoding="utf-8")
    for required in (
        "getAdvisorPermissions",
        "answerAdvisorPermission",
        "getElevatedUntil",
        "buildAdvisorPermissionAnswerPayload",
        "mapAdvisorPermissionRequests",
        "permissionModeLabelKey",
        "permissionModeTone",
        "permissionModeWarningKey",
        "permissionRequestStatusKey",
        "permissionRequestStatusTone",
        "isActingPermissionMode",
        "ADVISOR_PERMISSION_DECISIONS.ALLOW_ONCE",
        "ADVISOR_PERMISSION_DECISIONS.ALLOW_TURN",
        "ADVISOR_PERMISSION_DECISIONS.DENY",
        "ADVISOR_PERMISSION_SUMMARY_PREVIEW_LINES",
        "function renderModeBadge(",
        "function isElevated(",
        "function buildPermissionCard(",
        "function renderTurnPermissionCards(",
        "function refreshPermissions(",
        "function pollPermissions(",
        "function submitPermissionAnswer(",
        "function handleAnswerPermission(",
        "function openPasswordStep(",
        "function openTurnPasswordStep(",
        "function performSend(",
        "advisor.modeBadge",
        "advisor.permission.allowOnce",
        "advisor.permission.allowTurn",
        "advisor.permission.deny",
        "advisor.permission.showAll",
        "advisor.permission.showLess",
        "advisor.permission.timeLeft",
        "advisor.permission.readOnlyNote",
        "advisor.permission.cardsLabel",
        "advisor.permission.turnPasswordTitle",
        "advisor.permission.passwordTitle",
        "agm-advisor-mode",
        "agm-advisor-mode-badge",
        "agm-advisor-permissions",
        "agm-permission-card",
        "agm-permission-card--waiting",
        "agm-permission-card--closed",
        "agm-permission-tool",
        "agm-permission-summary",
        "agm-permission-summary--clamped",
        "agm-permission-show-all",
        "agm-permission-remaining",
        "agm-permission-actions",
        "agm-permission-note",
        'ev.type === "permission_request"',
        'ev.type === "permission_answer"',
        'passwordInput.type = "password"',
        'passwordInput.autocomplete = "current-password"',
        'passwordInput.value = ""',
    ):
        assert required in panel_src, f"components/advisor-panel.js missing '{required}'"

    # The card shows the summary whole and offers "show all" instead of truncating it.
    assert "summaryEl.textContent = request.summary" in panel_src, (
        "the card renders the exact command or file change with textContent, never truncated"
    )
    assert "summaryLines > ADVISOR_PERMISSION_SUMMARY_PREVIEW_LINES" in panel_src
    # The badge sits at the top of the panel and is rendered with the header.
    assert "headLeft.appendChild(modeBadgeWrap)" in panel_src
    assert "renderModeBadge();" in panel_src
    # An acting turn asks for the password before it sends.
    assert "isActingPermissionMode(currentPermissionMode()) && !isElevated()" in panel_src
    assert "openTurnPasswordStep(trimmed)" in panel_src
    # Answering needs the elevation window or the password.
    assert "if (!isElevated()) {" in panel_src
    # Cards come from the stream live and from the route on reload.
    assert "refreshPermissions();" in panel_src
    assert "createLiveRefresh(() => pollPermissions()" in panel_src
    assert "permissionsRefresh.destroy();" in panel_src
    # The password is never stored: the field is cleared on close and on a failed answer.
    assert "passwordInput = null;" in panel_src
    assert "console." not in panel_src, "the panel must never log the password"

    # --- The Settings screen --------------------------------------------------
    settings_src = (UI_ROOT / "screens" / "settings.js").read_text(encoding="utf-8")
    for required in (
        "function renderAdvisorPermissionModeCard(",
        "function renderAdvisorWorkspaceCard(",
        "mapAdvisorPermissionSettings",
        "isActingPermissionMode",
        "permissionModeLabelKey",
        "permissionModeWarningKey",
        "DECISION_FAMILIES.CONFIG_SET",
        "buildConfigSetPayload",
        '"advisor.permission_mode"',
        '"advisor.workspace"',
        "onConfigSet",
        "permissionSettings.offered",
        "permissionSettings.warnings[mode]",
        "agm-advisor-mode-options",
        "agm-advisor-mode-option",
        "agm-advisor-mode-option-warning",
        "agm-advisor-workspace-list",
        "agm-advisor-workspace-item",
        "agm-advisor-workspace-path",
        "agm-advisor-workspace-empty",
        "agm-advisor-workspace-add",
        "agm-advisor-subheading",
        "settings.advisorPermissionModeLabel",
        "settings.advisorPermissionModeHelp",
        "settings.advisorPermissionModeSave",
        "settings.advisorWorkspaceLabel",
        "settings.advisorWorkspaceHelp",
        "settings.advisorWorkspaceEmpty",
        "settings.advisorWorkspacePathLabel",
        "settings.advisorWorkspaceAdd",
        "settings.advisorWorkspaceRemove",
        "settings.advisorWorkspaceSave",
    ):
        assert required in settings_src, f"screens/settings.js missing '{required}'"

    # Only the modes the backend and the installed CLI offer are rendered, and each acting mode shows its warning
    # next to it before it can be chosen.
    assert "for (const mode of permissionSettings.offered)" in settings_src
    assert "warningText.textContent = t(warningKey);" in settings_src
    # Both go through config.set, which is Critical and asks for the password.
    assert 'onConfigSet("advisor.permission_mode", mode)' in settings_src
    assert 'onConfigSet("advisor.workspace", folders)' in settings_src
    assert "DECISION_FAMILIES.CONFIG_SET," in settings_src

    # --- Catalogs -------------------------------------------------------------
    tr = _read_catalog("tr")
    en = _read_catalog("en")
    assert tr["advisor.permission.allowOnce"] == "Bir kez izin ver"
    assert tr["advisor.permission.allowTurn"] == "Bu yanıt boyunca izin ver"
    assert tr["advisor.permission.deny"] == "Reddet"
    assert en["advisor.permission.allowOnce"] == "Allow once"
    assert en["advisor.permission.allowTurn"] == "Allow for this answer"
    assert en["advisor.permission.deny"] == "Deny"
    for key in (
        "advisor.mode.read",
        "advisor.mode.manual",
        "advisor.mode.auto",
        "advisor.mode.full",
        "advisor.modeBadge",
        "advisor.permission.cardsLabel",
        "advisor.permission.unknownTool",
        "advisor.permission.timeLeft",
        "advisor.permission.expired",
        "advisor.permission.requestedAt",
        "advisor.permission.showAll",
        "advisor.permission.showLess",
        "advisor.permission.statusWaiting",
        "advisor.permission.statusAllowed",
        "advisor.permission.statusDenied",
        "advisor.permission.statusExpired",
        "advisor.permission.readOnlyNote",
        "advisor.permission.answeredToast",
        "advisor.permission.answeredElsewhere",
        "advisor.permission.expiredToast",
        "advisor.permission.answerFailed",
        "advisor.permission.passwordTitle",
        "advisor.permission.passwordBody",
        "advisor.permission.passwordSubmit",
        "advisor.permission.passwordFailed",
        "advisor.permission.turnPasswordTitle",
        "advisor.permission.turnPasswordBody",
        "advisor.permission.turnPasswordSubmit",
        "settings.advisorPermissionModeLabel",
        "settings.advisorPermissionModeHelp",
        "settings.advisorPermissionModeSave",
        "settings.advisorWorkspaceLabel",
        "settings.advisorWorkspaceHelp",
        "settings.advisorWorkspaceEmpty",
        "settings.advisorWorkspacePathLabel",
        "settings.advisorWorkspacePathHelp",
        "settings.advisorWorkspacePlaceholder",
        "settings.advisorWorkspaceAdd",
        "settings.advisorWorkspaceRemove",
        "settings.advisorWorkspaceRemoveLabel",
        "settings.advisorWorkspacePathRequired",
        "settings.advisorWorkspaceDuplicate",
        "settings.advisorWorkspaceSave",
    ):
        assert tr.get(key, "").strip(), f"Missing tr.json key '{key}'"
        assert en.get(key, "").strip(), f"Missing en.json key '{key}'"

    # Every warning the document names is a catalog key the GUI can render, in both languages.
    for mode, warning_key in warnings.items():
        assert tr.get(warning_key, "").strip(), f"Missing tr.json warning for '{mode}' ({warning_key})"
        assert en.get(warning_key, "").strip(), f"Missing en.json warning for '{mode}' ({warning_key})"
        assert warning_key.startswith("advisor.modeWarning."), (
            f"the warning of '{mode}' must be a catalog key the GUI uses, got '{warning_key}'"
        )
    # The warnings say what an acting mode gives away (ADR 0019 §3.5), in plain words.
    for mode in acting_mode_ids:
        warning_key = warnings[mode]
        assert "yetki" in tr[warning_key].lower(), (
            f"tr.json['{warning_key}'] must say the advisor acts with the owner's permissions"
        )
        assert "permission" in en[warning_key].lower(), (
            f"en.json['{warning_key}'] must say the advisor acts with the owner's permissions"
        )

    # --- Styles ---------------------------------------------------------------
    css_src = (UI_ROOT / "styles" / "components.css").read_text(encoding="utf-8")
    for selector in (
        ".agm-advisor-mode",
        ".agm-advisor-mode-badge",
        ".agm-advisor-permissions",
        ".agm-permission-card",
        ".agm-permission-card--waiting",
        ".agm-permission-card--closed",
        ".agm-permission-tool",
        ".agm-permission-summary",
        ".agm-permission-summary--clamped",
        ".agm-permission-show-all",
        ".agm-permission-meta",
        ".agm-permission-remaining",
        ".agm-permission-actions",
        ".agm-permission-note",
        ".agm-advisor-subheading",
        ".agm-advisor-mode-options",
        ".agm-advisor-mode-option",
        ".agm-advisor-mode-option-warning",
        ".agm-advisor-workspace-list",
        ".agm-advisor-workspace-item",
        ".agm-advisor-workspace-path",
        ".agm-advisor-workspace-empty",
        ".agm-advisor-workspace-add",
        ".agm-radio",
    ):
        assert selector in css_src, f"styles/components.css missing '{selector}'"
    # The summary wraps and is never cut off without the "show all" control.
    summary_block = css_src[css_src.index(".agm-permission-summary {") :]
    summary_block = summary_block[: summary_block.index("\n}")]
    assert "white-space: pre-wrap" in summary_block
    assert "overflow-wrap: anywhere" in summary_block

    # --- The design document --------------------------------------------------
    design_doc = (REPO_ROOT / "docs" / "gui-design.md").read_text(encoding="utf-8")
    for required in (
        "advisor.permission_mode",
        "permission_modes_offered",
        "card_expiry",
        "GET /ui/api/advisor/permissions",
        "/ui/api/advisor/permissions/<request_id>/answer",
        "permission_request",
        "permission_answer",
        "agm-advisor-mode-badge",
        "agm-permission-card",
        "agm-permission-summary",
        "agm-advisor-workspace-list",
        "Bir kez izin ver",
        "Bu yanıt boyunca izin ver",
        "Reddet",
        "advisor-permissions.json",
        "advisor-permission-events.json",
    ):
        assert required in design_doc, f"docs/gui-design.md missing '{required}'"


def test_the_panel_fixes_of_the_review_are_in_the_source() -> None:
    """The panel bugs the security review found: past cards, the 409 sentences, the lock, the other-tab note."""
    panel_src = (UI_ROOT / "components" / "advisor-panel.js").read_text(encoding="utf-8")

    # (1) Every turn of the conversation on screen is polled, not only the ones that already carry a card: a reload
    # or a conversation switch shows the allowed, denied and expired cards of past turns too. The list is rebuilt
    # from the rendered turns on every pass, so a conversation the owner left is never polled again.
    refresh_block = panel_src[panel_src.index("async function refreshPermissions(") :]
    refresh_block = refresh_block[: refresh_block.index("async function pollPermissions(")]
    assert "const turnIds = Array.from(turnDomMap.keys());" in refresh_block, (
        "refreshPermissions must poll the active conversation's turns, not only the ones with a card"
    )
    assert "permissionRequests.values()" not in refresh_block, (
        "refreshPermissions must not build its turn list from the cards it already has"
    )
    assert "prunePermissionRequests(turnIds);" in refresh_block, (
        "a conversation the owner left must not keep its cards, or its polling, alive"
    )

    # (2) The two 409s that name a setting show the server's own sentence.
    send_block = panel_src[panel_src.index("async function performSend(") :]
    send_block = send_block[: send_block.index("async function handleStopTurn(")]
    assert 'error.code === "workspace_required"' in send_block
    assert 'error.code === "permission_mode_unsupported"' in send_block
    assert "composerError = serverMessage(error) || t(\"advisor.sendFailed\");" in send_block, (
        "a 409 that names the setting must show the server's message, not the generic failure"
    )
    assert "function serverMessage(error)" in panel_src

    # (3) A locked GUI reaches the password step, which renders the lock countdown, instead of a generic toast.
    answer_block = panel_src[panel_src.index("async function submitPermissionAnswer(") :]
    answer_block = answer_block[: answer_block.index("async function handleAnswerPermission(")]
    assert "error.status === 423" in answer_block and 'error.code === "locked"' in answer_block, (
        "submitPermissionAnswer must rethrow 423 locked to the password step"
    )
    assert "error.status === 423" in send_block and 'error.code === "locked"' in send_block, (
        "performSend must rethrow 423 locked to the password step"
    )

    # (4) The "answered in another tab or expired" note is only for a card this tab never answered.
    assert "const answeredInThisTab = new Set();" in panel_src
    assert "answeredInThisTab.add(request.requestId);" in panel_src
    assert "if (!answeredInThisTab.has(request.requestId)) {" in panel_src, (
        "a card the owner answered in this tab must not say it was answered in another tab"
    )


def test_phase9_gate_discover_projects_and_model_dispatch() -> None:
    """ADR 0019 §2.6: the two command groups that had no GUI route, on their screens."""
    tr = _read_catalog("tr")
    en = _read_catalog("en")

    # --- `discover-projects` (Read): the projects screen's own action ------------------------------------------------
    api_src = (UI_ROOT / "api.js").read_text(encoding="utf-8")
    for required in (
        "export function getDiscoveredProjects(",
        '"/ui/api/projects/discover"',
    ):
        assert required in api_src, f"api.js missing '{required}'"

    projects_model_src = (UI_ROOT / "models" / "projects.js").read_text(encoding="utf-8")
    for required in (
        "export const DISCOVERED_PROJECTS_KEYS = Object.freeze({",
        "export function mapDiscoveredProjectsDocument(",
        "export function suggestProjectKey(",
        'projectId: "project_id"',
        'configFile: "config_file"',
        'registered: "registered"',
        'projectKey: "project_key"',
    ):
        assert required in projects_model_src, f"models/projects.js missing '{required}'"

    projects_screen_src = (UI_ROOT / "screens" / "projects.js").read_text(encoding="utf-8")
    for required in (
        "getDiscoveredProjects",
        "mapDiscoveredProjectsDocument",
        "suggestProjectKey",
        "openDiscoverProjectsDialog",
        "projects.discover",
        "projects.discoverDialogTitle",
        "projects.discoverRegister",
        "projects.discoverRegistered",
        "projects.discoverEmptyTitle",
        "projects.discoverErrorTitle",
        "agm-discover-list",
        "agm-discover-item",
        "prefill",
        "DECISION_FAMILIES.PROJECT_REGISTER",
    ):
        assert required in projects_screen_src, f"screens/projects.js missing '{required}'"
    # Discovery decides nothing: the register operation keeps its own preview, password and checks.
    assert "openDecisionDialog({" in projects_screen_src
    assert "buildProjectRegisterPayload(" in projects_screen_src

    discovered_fx = _load_gui_fixture("discovered-projects.json")
    assert discovered_fx["count"] == len(discovered_fx["projects"])
    assert any(item["registered"] for item in discovered_fx["projects"]), (
        "discovered-projects.json must carry a registered item"
    )
    assert any(not item["registered"] for item in discovered_fx["projects"]), (
        "discovered-projects.json must carry an unregistered item"
    )
    for item in discovered_fx["projects"]:
        assert isinstance(item["folders"], list) and item["folders"]
        assert isinstance(item["project_id"], str) and item["project_id"].strip()
        if item["registered"]:
            assert isinstance(item["project_key"], str) and item["project_key"].strip()
        else:
            assert item["project_key"] is None

    # --- `model-dispatch` (Critical): the family, the form and the models screen's action ---------------------------
    decisions_model_src = (UI_ROOT / "models" / "decisions.js").read_text(encoding="utf-8")
    for required in (
        'MODELS_DISPATCH: "models.dispatch"',
        '"models.dispatch": "decisions.family.modelsDispatch"',
        "DECISION_FAMILIES.MODELS_DISPATCH",
        "export const DISPATCH_TASK_TYPES = Object.freeze([",
        "export const DISPATCH_SEVERITIES = Object.freeze([",
        "export const DISPATCH_INTENTS = Object.freeze([",
        "export const DISPATCH_PROMPT_MAX_LENGTH = 20000",
        "export const DISPATCH_TIMEOUT_MIN = 10",
        "export const DISPATCH_TIMEOUT_MAX = 1800",
        "export const DISPATCH_TIMEOUT_DEFAULT = 120",
        "export function buildModelsDispatchPayload(",
        '"ROUTINE_VERIFICATION"',
        '"REQUIRED_CRITICAL_VERIFICATION"',
    ):
        assert required in decisions_model_src, f"models/decisions.js missing '{required}'"
    # A dispatch spends quota, so the confirmation shows the quota box like the other spending operations.
    quota_block = decisions_model_src.split("export const QUOTA_SPENDING_FAMILIES", 1)[1].split("]);", 1)[0]
    assert "DECISION_FAMILIES.MODELS_DISPATCH" in quota_block

    dialog_src = (UI_ROOT / "components" / "decision-dialog.js").read_text(encoding="utf-8")
    for required in (
        "export function openModelDispatchDialog(",
        "DECISION_FAMILIES.MODELS_DISPATCH",
        "buildModelsDispatchPayload",
        "DISPATCH_TASK_TYPES",
        "DISPATCH_SEVERITIES",
        "DISPATCH_INTENTS",
        "DISPATCH_PROMPT_MAX_LENGTH",
        "DISPATCH_TIMEOUT_MIN",
        "DISPATCH_TIMEOUT_MAX",
        "models.dispatchTaskTypeLabel",
        "models.dispatchPromptLabel",
        "models.dispatchPromptRequired",
        "models.dispatchPromptTooLong",
        "models.dispatchSeverityLabel",
        "models.dispatchIntentLabel",
        "models.dispatchTimeoutLabel",
        "models.dispatchTimeoutRange",
        "models.dispatchProjectLabel",
        "models.dispatchProjectNone",
        "models.dispatchEscalateLabel",
        "models.dispatchEscalateReasonRequired",
        "decisions.actionModelsDispatch",
        "agm-dispatch-count",
    ):
        assert required in dialog_src, f"components/decision-dialog.js missing '{required}'"

    models_screen_src = (UI_ROOT / "screens" / "models.js").read_text(encoding="utf-8")
    for required in (
        "openModelDispatchDialog",
        "openDispatchOperationDialog",
        "onDispatch",
        "models.opDispatch",
        "getProjects",
        "mapProjectsDocument",
        "decisions.family.modelsDispatch",
        "extractDecisionJobId",
    ):
        assert required in models_screen_src, f"screens/models.js missing '{required}'"

    # --- the catalogs, in both languages ---------------------------------------------------------------------------
    for key in (
        "projects.discover",
        "projects.discoverDialogTitle",
        "projects.discoverLoading",
        "projects.discoverEmptyTitle",
        "projects.discoverEmptyBody",
        "projects.discoverErrorTitle",
        "projects.discoverErrorBody",
        "projects.discoverRegistered",
        "projects.discoverRegister",
        "models.opDispatch",
        "models.dispatchDialogIntro",
        "models.dispatchTaskTypeLabel",
        "models.dispatchTaskTypeHelp",
        "models.dispatchPromptLabel",
        "models.dispatchPromptPlaceholder",
        "models.dispatchPromptHelp",
        "models.dispatchPromptCount",
        "models.dispatchPromptRequired",
        "models.dispatchPromptTooLong",
        "models.dispatchSeverityLabel",
        "models.dispatchSeverityHelp",
        "models.dispatchIntentLabel",
        "models.dispatchIntentHelp",
        "models.dispatchTimeoutLabel",
        "models.dispatchTimeoutHelp",
        "models.dispatchTimeoutRange",
        "models.dispatchProjectLabel",
        "models.dispatchProjectHelp",
        "models.dispatchProjectNone",
        "models.dispatchEscalateLabel",
        "models.dispatchEscalateHelp",
        "models.dispatchEscalateReasonLabel",
        "models.dispatchEscalateReasonPlaceholder",
        "models.dispatchEscalateReasonHelp",
        "models.dispatchEscalateReasonRequired",
        "decisions.family.modelsDispatch",
        "decisions.actionModelsDispatch",
    ):
        assert tr.get(key, "").strip(), f"Missing tr.json value for '{key}'"
        assert en.get(key, "").strip(), f"Missing en.json value for '{key}'"

    assert tr["projects.discover"] == "Projeleri keşfet"
    assert en["projects.discover"] == "Discover projects"
    assert tr["models.opDispatch"] == "Görev gönder"
    assert en["models.opDispatch"] == "Dispatch a task"
    assert tr["decisions.family.modelsDispatch"] == "Bir modele görev gönder"
    assert en["decisions.family.modelsDispatch"] == "Dispatch a task to a model"
    assert tr["decisions.actionModelsDispatch"] == "Görevi gönder"
    assert en["decisions.actionModelsDispatch"] == "Dispatch the task"
    assert tr["models.dispatchProjectNone"] == "Depo yok"
    assert en["models.dispatchProjectNone"] == "No repository"

    # --- the styles and the design doc -----------------------------------------------------------------------------
    css_src = (UI_ROOT / "styles" / "components.css").read_text(encoding="utf-8")
    for selector in (
        ".agm-discover-list",
        ".agm-discover-item",
        ".agm-discover-main",
        ".agm-discover-name",
        ".agm-discover-meta",
        ".agm-discover-folder",
        ".agm-discover-actions",
        ".agm-dispatch-count",
    ):
        assert selector in css_src, f"styles/components.css missing '{selector}'"

    design_doc = (REPO_ROOT / "docs" / "gui-design.md").read_text(encoding="utf-8")
    for required in (
        "discover-projects",
        "GET /ui/api/projects/discover",
        "models.dispatch",
        "openModelDispatchDialog",
        "openDiscoverProjectsDialog",
        "Projeleri keşfet",
        "Görev gönder",
    ):
        assert required in design_doc, f"docs/gui-design.md missing '{required}'"


def test_phase9_part9_the_save_button_after_the_auto_edits_migration() -> None:
    """ADR 0020 §1: a file that still names `auto_edits` can be saved as Auto without switching modes first.

    The screen reads the effective mode (Auto) and the removed one (`auto_edits`), so the selected mode already equals
    the effective one. Saving is what writes the new value to disk, so the button must stay enabled and the submit must
    go through while the file still names the old mode.
    """
    settings_src = (UI_ROOT / "screens" / "settings.js").read_text(encoding="utf-8")
    card = settings_src[settings_src.index("function renderAdvisorPermissionModeCard("):]
    card = card[: card.index("\n}\n") + 3]

    assert "const migrated = Boolean(permissionSettings.migratedFrom);" in card
    assert "const changed = selectedMode !== permissionSettings.mode || migrated;" in card
    # The save is also blocked while an acting mode has no workspace folder (ADR 0019 §3.2): the server refuses that
    # write, so the card says why and offers the folder field instead of opening a confirmation that would fail.
    assert "saveBtn.disabled = !changed || blocked;" in card
    assert "if (selectedMode === permissionSettings.mode && !migrated) {" in card
    assert "onSaveMode(selectedMode);" in card
    # The save writes the effective mode, which is Auto for a migrated file, so `config.set` stores "auto".
    assert 'onConfigSet("advisor.permission_mode", mode)' in settings_src

    # The model normalizes the stored value, so the screen never offers the removed mode and never saves it.
    model_src = (UI_ROOT / "models" / "advisor.js").read_text(encoding="utf-8")
    assert 'AUTO_EDITS: "auto_edits"' not in model_src
    assert "migratedFrom: \"migrated_from\"" in model_src


def test_phase9_part9_a_locked_card_offers_allow_once_and_deny_only() -> None:
    """ADR 0020 §2: "allow for the rest of this turn" never covers a locked action, so the card does not offer it."""
    panel_src = (UI_ROOT / "components" / "advisor-panel.js").read_text(encoding="utf-8")

    assert "if (!request.turnEnded && !request.lockedReason) {" in panel_src
    assert "advisor.permission.allowTurn" in panel_src
    # An allow that started no continuation turn says why, in both languages.
    assert "response.continuation_refused" in panel_src
    assert "advisor.permission.continuationRefusedReadMode" in panel_src
    assert "advisor.permission.continuationRefusedUnavailable" in panel_src

    tr = _read_catalog("tr")
    en = _read_catalog("en")
    for key in (
        "advisor.permission.continuationRefusedReadMode",
        "advisor.permission.continuationRefusedUnavailable",
        "alerts.code.permissionWaiting.title",
        "alerts.code.permissionWaiting.detail",
        "alerts.code.permissionWaiting.remedy",
    ):
        assert tr.get(key, "").strip(), f"Missing tr.json key '{key}'"
        assert en.get(key, "").strip(), f"Missing en.json key '{key}'"
    # The Turkish texts are Turkish, not the English fallback.
    assert tr["advisor.permission.continuationRefusedReadMode"] != en["advisor.permission.continuationRefusedReadMode"]
    assert tr["alerts.code.permissionWaiting.title"] != en["alerts.code.permissionWaiting.title"]

def test_the_scrollers_hold_their_absolutely_positioned_helpers() -> None:
    """A visually hidden caption inside the main scroller must not be placed against the page: it would escape the
    clipping and let the whole page scroll past the shell into empty space."""
    import re

    layout_css = (UI_ROOT / "styles" / "layout.css").read_text(encoding="utf-8")
    for selector in (".agm-main-scroll", ".agm-workspace", ".agm-advisor"):
        block = re.search(re.escape(selector) + r" \{([^}]*)\}", layout_css)
        assert block is not None, selector
        assert "position: relative;" in block.group(1), selector


def test_the_models_edit_mode_and_the_pins_are_wired() -> None:
    """ADR 0011 §11: the Models screen edits the table, saves it as pins or applies it once, in en and tr."""
    screen_src = (UI_ROOT / "screens" / "models.js").read_text(encoding="utf-8")
    for required in (
        "function renderEditTableSection(",
        "function renderEditTierCard(",
        "ROUTING_TIERS",
        "routingEditPins(editTable)",
        "routingEditChanges(editTable",
        "routingCandidatesToAdd(",
        "initialRoutingEditTable(",
        "DECISION_FAMILIES.ROUTING_PINS_SET",
        "DECISION_FAMILIES.ROUTING_TABLE_APPLY",
        "buildRoutingPinsSetPayload(",
        "buildRoutingTableApplyPayload(",
        't("models.editHeading")',
        't("models.editSaveAsPins")',
        't("models.editApplyOnce")',
        't("models.editReset")',
        "onTogglePin(",
        "onMove(",
        "onRemove(",
        "onAdd(",
        "pinInput.type = \"checkbox\"",
        "aria-label",
        "renderEditTableSection(state, editHandlers)",
    ):
        assert required in screen_src, f"screens/models.js is missing '{required}'"

    decisions_src = (UI_ROOT / "models" / "decisions.js").read_text(encoding="utf-8")
    for required in (
        'ROUTING_PINS_SET: "routing.pins.set"',
        'ROUTING_TABLE_APPLY: "routing.table.apply"',
        'export const ROUTING_TIERS = Object.freeze(["ENTRY", "STANDARD", "CRITICAL", "CATASTROPHIC"]);',
        "export function buildRoutingPinsSetPayload(",
        "export function buildRoutingTableApplyPayload(",
        '"routing.pins.set": "decisions.family.routingPinsSet"',
        '"routing.table.apply": "decisions.family.routingTableApply"',
    ):
        assert required in decisions_src, f"models/decisions.js is missing '{required}'"

    models_src = (UI_ROOT / "models" / "models.js").read_text(encoding="utf-8")
    for required in (
        "export function mapRoutingCandidates(",
        "export function initialRoutingEditTable(",
        "export function routingTierRefs(",
        "export function routingEditPins(",
        "export function routingEditChanges(",
        "export function routingCandidatesToAdd(",
        "MODELS_KEYS.root.routingCandidates",
    ):
        assert required in models_src, f"models/models.js is missing '{required}'"

    tr = _read_catalog("tr")
    en = _read_catalog("en")
    # The owner's Turkish string, and the two ways to save.
    assert tr["models.editHeading"] == "Tabloyu düzenle"
    assert tr["models.editSaveAsPins"].strip() and en["models.editSaveAsPins"].strip()
    assert tr["models.editApplyOnce"].strip() and en["models.editApplyOnce"].strip()
    for key in (
        "decisions.family.routingPinsSet",
        "decisions.family.routingTableApply",
        "alerts.code.pinnedModelUnavailable.title",
        "alerts.code.pinnedModelUnavailable.detail",
        "alerts.code.pinnedModelUnavailable.remedy",
    ):
        assert tr.get(key, "").strip() and en.get(key, "").strip(), key


def _run_node_module(script: str) -> str:
    """Execute a small ES module snippet with Node.js (skipped only when node is absent)."""
    import shutil
    import subprocess

    node = shutil.which("node")
    if node is None:
        import pytest

        pytest.skip("node is not installed")
    completed = subprocess.run(
        [node, "--input-type=module", "-e", script],
        capture_output=True,
        text=True,
        encoding="utf-8",
        timeout=20,
        check=False,
    )
    assert completed.returncode == 0, completed.stderr or completed.stdout
    return completed.stdout.strip()


def test_table_and_table_list_schema_fields_parse_and_render_json() -> None:
    """`table` and `table_list` schema fields must render as JSON textareas and parse to objects/arrays of objects."""
    settings_screen = (UI_ROOT / "screens" / "settings.js").read_text(encoding="utf-8")
    assert 'spec.type === "table"' in settings_screen
    assert 'spec.type === "table_list"' in settings_screen

    models_url = (UI_ROOT / "models" / "settings.js").as_uri()
    out = _run_node_module(
        f"""
        import {{ parseSchemaFieldValue }} from {json.dumps(models_url)};
        const okTable = parseSchemaFieldValue({{ type: "table", required: false }}, '{{"max_ms": 250}}');
        const badTable = parseSchemaFieldValue({{ type: "table", required: false }}, '[1, 2]');
        const okList = parseSchemaFieldValue({{ type: "table_list", required: true }}, '[{{"name": "p1"}}]');
        const badList = parseSchemaFieldValue({{ type: "table_list", required: true }}, '["not-an-object"]');
        const badJson = parseSchemaFieldValue({{ type: "table", required: true }}, '{{bad');
        console.log(JSON.stringify({{ okTable, badTable, okList, badList, badJson }}));
        """
    )
    result = json.loads(out)
    assert result["okTable"] == {"ok": True, "value": {"max_ms": 250}}
    assert result["badTable"] == {"ok": False, "errorKey": "settings.errorJsonInvalid"}
    assert result["okList"] == {"ok": True, "value": [{"name": "p1"}]}
    assert result["badList"] == {"ok": False, "errorKey": "settings.errorJsonInvalid"}
    assert result["badJson"] == {"ok": False, "errorKey": "settings.errorJsonInvalid"}


def test_engine_uninstall_transitions_to_engine_stopped() -> None:
    """`engine.uninstall` stops the Engine, so both engine.js and shell.js must transition to onEngineStopped."""
    engine_src = (UI_ROOT / "screens" / "engine.js").read_text(encoding="utf-8")
    assert "DECISION_FAMILIES.ENGINE_UNINSTALL," in engine_src
    uninstall_idx = engine_src.index("onUninstallAutostart:")
    uninstall_block = engine_src[uninstall_idx : uninstall_idx + 260]
    assert "openEngineControlOperation(" in uninstall_block
    assert "context.onEngineStopped" in uninstall_block

    shell_src = (UI_ROOT / "screens" / "shell.js").read_text(encoding="utf-8")
    assert shell_src.count("DECISION_FAMILIES.ENGINE_UNINSTALL") >= 2


def test_modal_stack_keeps_nested_dialog_escape_and_focus_isolated() -> None:
    """A dialog opened over a side sheet must keep Escape and Tab isolated and restore focus per layer."""
    dialog_src = (UI_ROOT / "components" / "dialog.js").read_text(encoding="utf-8")
    sheet_src = (UI_ROOT / "components" / "side-sheet.js").read_text(encoding="utf-8")
    for src in (dialog_src, sheet_src):
        assert "./modal-stack.js" in src
        assert "isTopModal(scrim)" in src
        assert "pushModal(scrim" in src
        assert "popModal(scrim)" in src

    stack_url = (UI_ROOT / "components" / "modal-stack.js").as_uri()
    out = _run_node_module(
        f"""
        import {{ pushModal, popModal, isTopModal, modalStackDepth }} from {json.dumps(stack_url)};
        const focused = [];
        const makeEl = (name) => ({{ name, isConnected: true, focus() {{ focused.push(name); }} }});
        const trigger = makeEl("trigger");
        const sheetBtn = makeEl("sheetBtn");
        const sheet = {{ id: "sheet" }};
        const dlg = {{ id: "dialog" }};

        pushModal(sheet, trigger);
        const top1 = [isTopModal(sheet), isTopModal(dlg), modalStackDepth()];
        pushModal(dlg, sheetBtn);
        const top2 = [isTopModal(sheet), isTopModal(dlg), modalStackDepth()];
        popModal(dlg);
        const top3 = [isTopModal(sheet), isTopModal(dlg), modalStackDepth()];
        popModal(sheet);
        const top4 = [isTopModal(sheet), isTopModal(dlg), modalStackDepth()];
        console.log(JSON.stringify({{ top1, top2, top3, top4, focused }}));
        """
    )
    data = json.loads(out)
    assert data["top1"] == [True, False, 1]
    assert data["top2"] == [False, True, 2]
    assert data["top3"] == [True, False, 1]
    assert data["top4"] == [False, False, 0]
    assert data["focused"] == ["sheetBtn", "trigger"]


def test_all_settings_group_tables_have_localized_headings() -> None:
    """`quota` and `discovery` (and all other non-acronym settings groups) map to localized i18n keys."""
    from agi_maestro import gui_settings

    models_url = (UI_ROOT / "models" / "settings.js").as_uri()
    tables = [group.table for group in gui_settings.SETTINGS_GROUPS if group.table != "mcp"]
    out = _run_node_module(
        f"""
        import {{ settingGroupLabelKey }} from {json.dumps(models_url)};
        const tables = {json.dumps(tables)};
        const mapped = Object.fromEntries(tables.map((t) => [t, settingGroupLabelKey(t)]));
        console.log(JSON.stringify(mapped));
        """
    )
    mapped = json.loads(out)
    en = _read_catalog("en")
    tr = _read_catalog("tr")
    for table, key in mapped.items():
        assert key, f"Settings group '{table}' is missing a SETTINGS_GROUP_LABEL_KEYS entry"
        assert en.get(key, "").strip(), f"Missing en.json key '{key}' for group '{table}'"
        assert tr.get(key, "").strip(), f"Missing tr.json key '{key}' for group '{table}'"
    assert mapped["quota"] == "settings.group.quota_reserve"
    assert mapped["discovery"] == "settings.group.discovery"
    assert tr["settings.group.discovery"] == "Keşif"
    assert tr["settings.group.quota_reserve"] == "Yedek kota payları"


def test_suggest_project_key_handles_windows_backslash_paths() -> None:
    """`suggestProjectKey` must split on both `\\` and `/` so Windows paths yield the folder name."""
    projects_url = (UI_ROOT / "models" / "projects.js").as_uri()
    out = _run_node_module(
        f"""
        import {{ suggestProjectKey }} from {json.dumps(projects_url)};
        console.log(JSON.stringify({{
          win: suggestProjectKey({{ folders: ["C:\\\\Users\\\\alice\\\\work\\\\my-app"] }}),
          winTrailing: suggestProjectKey({{ folders: ["C:\\\\Users\\\\alice\\\\work\\\\my-app\\\\"] }}),
          posix: suggestProjectKey({{ folders: ["/home/alice/work/my-app/"] }}),
        }}));
        """
    )
    assert json.loads(out) == {"win": "my-app", "winTrailing": "my-app", "posix": "my-app"}


def test_upkeep_model_keys_match_fixture() -> None:
    upkeep_fx = _load_gui_fixture("upkeep.json")
    _verify_model_keys(
        "upkeep.js",
        "UPKEEP_KEYS",
        {
            "root": upkeep_fx,
            "action": upkeep_fx["actions"][0],
            "counts": upkeep_fx["counts"],
            "learned": upkeep_fx["learned"][0],
            "review": upkeep_fx["review"],
            "update": upkeep_fx["update"],
            "updateCurrent": upkeep_fx["update"]["current"],
            "updateAvailable": upkeep_fx["update"]["available"],
            "updateLastResult": upkeep_fx["update"]["last_result"],
        },
    )


def test_upkeep_screen_registered_in_router_nav_and_overview() -> None:
    router_src = (UI_ROOT / "router.js").read_text(encoding="utf-8")
    assert 'first === "upkeep"' in router_src
    assert 'name: "upkeep"' in router_src

    shell_src = (UI_ROOT / "screens" / "shell.js").read_text(encoding="utf-8")
    assert 'from "./upkeep.js"' in shell_src
    assert 'route.name === "upkeep"' in shell_src
    assert "renderUpkeep(" in shell_src
    engine_nav_idx = shell_src.index('{ id: "engine", path: "/ui/engine"')
    upkeep_nav_idx = shell_src.index('{ id: "upkeep", path: "/ui/upkeep"')
    settings_nav_idx = shell_src.index('{ id: "settings", path: "/ui/settings"')
    assert engine_nav_idx < upkeep_nav_idx < settings_nav_idx, (
        "Upkeep navigation entry must appear directly after Engine and before Settings"
    )
    assert shell_src.count("DECISION_FAMILIES.UPDATE_INSTALL") >= 2

    api_src = (UI_ROOT / "api.js").read_text(encoding="utf-8")
    assert "export function getUpkeep(" in api_src
    assert "/ui/api/upkeep" in api_src

    upkeep_src = (UI_ROOT / "screens" / "upkeep.js").read_text(encoding="utf-8")
    assert "error.status === 404" in upkeep_src
    assert 't("upkeep.notAvailableTitle")' in upkeep_src
    assert "DECISION_FAMILIES.UPDATE_INSTALL" in upkeep_src
    assert "context.onEngineRestarting" in upkeep_src
    assert "DECISION_FAMILIES.UPKEEP_UNDO" in upkeep_src
    assert "DECISION_FAMILIES.UPKEEP_RUN" in upkeep_src
    assert "DECISION_FAMILIES.UPDATE_CHECK" in upkeep_src

    # Verify no hard-coded user-facing text in upkeep.js textContent assignments.
    hardcoded_text = re.findall(r"""\.textContent\s*=\s*(['"])([A-Za-z][^'"]{2,})\1""", upkeep_src)
    assert not hardcoded_text, f"Found hard-coded user-facing text in screens/upkeep.js: {hardcoded_text}"

    overview_src = (UI_ROOT / "screens" / "overview.js").read_text(encoding="utf-8")
    assert "getUpkeep(" in overview_src
    assert "OVERVIEW_UPKEEP_LIMIT" in overview_src
    assert '"/ui/upkeep"' in overview_src
    assert 't("overview.upkeepHeading")' in overview_src


def test_the_overview_upkeep_card_has_an_error_state_of_its_own() -> None:
    """A failed upkeep read is not an empty one: 5xx and a dropped connection get the error icon and the error text.

    The card used to fall through to its "nothing needed doing yet" branch with a green check, reporting healthy
    upkeep for a read that never answered.
    """
    source = (UI_ROOT / "screens" / "overview.js").read_text(encoding="utf-8")
    card = source[source.index("function renderUpkeepCard(upkeepState)") :]
    card = card[: card.index("\nfunction ")]
    assert "} else if (upkeepState.error) {" in card
    error_branch = card[card.index("} else if (upkeepState.error) {") :]
    error_branch = error_branch[: error_branch.index("} else if (upkeepState.loading")]
    assert 'icon("alert-triangle", { size: 16 })' in error_branch
    assert 't("upkeep.loadErrorTitle")' in error_branch
    assert 't("overview.upkeepEmpty")' not in error_branch, "a failed read must not read as an empty one"
    # The failed read is answered before the empty card, and a 404 keeps its own "not available" answer.
    assert card.index("upkeepState.unavailable") < card.index("upkeepState.error") < card.index(
        "t(\"overview.upkeepEmpty\")"
    )

    # The catch keeps 404 as "unavailable" and calls everything else a failed read.
    assert "const unavailable = error instanceof ApiError && error.status === 404;" in source
    assert "error: !unavailable," in source
    # A read that worked never renders the error state.
    assert "error: false," in source

    en = _read_catalog("en")
    tr = _read_catalog("tr")
    for catalog, label in ((en, "en"), (tr, "tr")):
        assert catalog.get("upkeep.loadErrorTitle", "").strip(), f"Missing {label}.json key 'upkeep.loadErrorTitle'"
    assert tr["upkeep.loadErrorTitle"] != en["upkeep.loadErrorTitle"]


def test_a_background_refresh_keeps_the_unsaved_update_mode_and_a_save_or_manual_refresh_drops_it() -> None:
    """The update mode's select is the owner's until a save or a manual refresh: a `job` event must not clear it."""
    source = (UI_ROOT / "screens" / "upkeep.js").read_text(encoding="utf-8")
    load_block = source[source.index("async function load({ userTriggered = false") :]
    load_block = load_block[: load_block.index("let unsubAlerts")]
    # One reset, and it is the manual branch's: a background refresh never reaches it.
    assert load_block.count("selectedUpdateMode = null;") == 1
    after_model = load_block[load_block.index("model = mapUpkeepDocument(raw);") :]
    guarded = after_model[: after_model.index("updatedLabel.textContent")]
    guarded_lines = guarded.splitlines()
    assert guarded_lines[0] == "model = mapUpkeepDocument(raw);", "the reset comes after the answer is mapped"
    assert guarded_lines[1].strip() == "if (userTriggered) {", (
        "the reset has to sit inside the manual-refresh branch"
    )
    assert "selectedUpdateMode = null;" in guarded

    # Every background path asks for the read that keeps it, and the refresh button asks for the one that drops it.
    assert "createLiveRefresh((reason) => load({ reason })" in source
    assert "      load({ userTriggered: true });" in source

    # Saving drops it, so the saved mode is the one the next read shows.
    save_block = source[source.index("onSaveMode: (nextMode) => {") :]
    save_block = save_block[: save_block.index("onCheckUpdate: () => {")]
    assert "onAfterCommit: () => {" in save_block
    assert "selectedUpdateMode = null;" in save_block


def test_upkeep_codes_and_alerts_have_en_and_tr_catalog_entries() -> None:
    tr = _read_catalog("tr")
    en = _read_catalog("en")

    assert en["nav.upkeep"] == "Upkeep"
    assert tr["nav.upkeep"] == "Bakım"

    code_keys = (
        "upkeep.code.auditRetry",
        "upkeep.code.deliveryRetry",
        "upkeep.code.repoMoved",
        "upkeep.code.autostartStale",
        "upkeep.code.holderMissing",
        "upkeep.code.diskLow",
        "upkeep.code.databaseCompact",
        "upkeep.code.timeLimit",
        "upkeep.code.advisorTune",
        "upkeep.code.owner",
        "upkeep.code.review",
        "upkeep.code.programUpdate",
    )
    for key in code_keys:
        assert en.get(key, "").strip(), f"Missing en.json key '{key}'"
        assert tr.get(key, "").strip(), f"Missing tr.json key '{key}'"
        assert tr[key] != en[key], f"tr.json['{key}'] must be translated, not English"

    # Turkish catalog entries for upkeep must use proper Turkish letters.
    tr_upkeep_blob = " ".join(v for k, v in tr.items() if k.startswith("upkeep.") or k == "nav.upkeep")
    for ch in ("ş", "ğ", "ı", "ç", "ö", "ü"):
        assert ch in tr_upkeep_blob.lower(), f"Expected proper Turkish character '{ch}' in upkeep tr.json texts"

    for key in (
        "decisions.family.upkeepUndo",
        "decisions.family.upkeepRun",
        "decisions.family.updateCheck",
        "decisions.family.updateInstall",
        "alerts.code.updateAvailable.title",
        "alerts.code.updateAvailable.detail",
        "alerts.code.updateAvailable.remedy",
        "alerts.code.updateFailed.title",
        "alerts.code.updateFailed.detail",
        "alerts.code.updateFailed.remedy",
    ):
        assert en.get(key, "").strip(), f"Missing en.json key '{key}'"
        assert tr.get(key, "").strip(), f"Missing tr.json key '{key}'"
        assert tr[key] != en[key], f"tr.json['{key}'] must be translated"


def test_upkeep_model_functions_run_under_node() -> None:
    en = _read_catalog("en")
    model_url = (UI_ROOT / "models" / "upkeep.js").as_uri()
    en_path = str(UI_ROOT / "i18n" / "en.json")
    tr_path = str(UI_ROOT / "i18n" / "tr.json")
    fx_path = str(GUI_FIXTURES_DIR / "upkeep.json")

    out = _run_node_module(
        f"""
        import fs from "node:fs";
        import {{
          UPKEEP_ACTION_CODES,
          mapUpkeepDocument,
          formatUpkeepActionSentence,
          formatSettingValueWithUnit,
          formatActionBeforeAfter,
          resolveSettingLabel,
          selectUpkeepAlerts,
          selectOverviewUpkeepActions,
        }} from {json.dumps(model_url)};

        const en = JSON.parse(fs.readFileSync({json.dumps(en_path)}, "utf8"));
        const tr = JSON.parse(fs.readFileSync({json.dumps(tr_path)}, "utf8"));
        const fx = JSON.parse(fs.readFileSync({json.dumps(fx_path)}, "utf8"));
        const makeHelpers = (cat) => ({{
          hasTranslation: (k) => Object.prototype.hasOwnProperty.call(cat, k),
          translate: (k, params) => {{
            let tpl = Object.prototype.hasOwnProperty.call(cat, k) ? cat[k] : k;
            if (params) {{
              tpl = tpl.replace(/\\{{([a-zA-Z0-9_]+)\\}}/g, (m, name) =>
                Object.prototype.hasOwnProperty.call(params, name) ? String(params[name]) : m
              );
            }}
            return tpl;
          }},
          formatNumber: (v) => String(v),
        }});

        const enH = makeHelpers(en);
        const trH = makeHelpers(tr);
        const mapped = mapUpkeepDocument(fx);

        const sentencesEn = {{}};
        const sentencesTr = {{}};
        for (const code of UPKEEP_ACTION_CODES) {{
          const sample = {{
            actionId: "A1",
            kind: "REPAIR",
            code,
            subject: code === "time_limit" || code === "advisor_tune" || code === "owner"
              ? "limits.audit_pass_seconds"
              : "alpha",
            projectKey: "alpha",
            reason: "Fallback reason",
            before: {{ "limits.audit_pass_seconds": 900 }},
            after: code === "review"
              ? {{ accepted: [{{ key: "x" }}], dropped: [] }}
              : code === "program_update"
                ? {{ version: "0.2.0" }}
                : {{ "limits.audit_pass_seconds": 1350 }},
          }};
          sentencesEn[code] = formatUpkeepActionSentence(sample, enH);
          sentencesTr[code] = formatUpkeepActionSentence(sample, trH);
        }}

        const unknownFallback = formatUpkeepActionSentence(
          {{ actionId: "U1", kind: "REPAIR", code: "future_code", reason: "Plain fallback sentence." }},
          enH
        );
        const minutesVal = formatSettingValueWithUnit("limits.audit_pass_seconds", 1350, enH);
        const secondsVal = formatSettingValueWithUnit("limits.audit_pass_seconds", 45, enH);
        const beforeAfter = formatActionBeforeAfter(mapped.actions[1], enH);
        const knownLabel = resolveSettingLabel("limits.audit_pass_seconds", enH);
        const unknownLabel = resolveSettingLabel("custom.unknown_key", enH);
        const filteredAlerts = selectUpkeepAlerts([
          {{ id: "1", code: "update_available", remedy: {{ screen: "/ui/upkeep" }} }},
          {{ id: "2", code: "disk_low", remedy: {{ screen: "/ui/engine" }} }},
          {{ id: "3", code: "job_failed", remedy: {{ screen: "/ui/jobs" }} }},
          {{ id: "4", code: "custom_code", remedy: {{ screen: "/ui/upkeep" }} }},
        ]).map((a) => a.id);
        const overviewTop = selectOverviewUpkeepActions(mapped.actions).map((a) => a.actionId);

        console.log(JSON.stringify({{
          enabled: mapped.enabled,
          actionCount: mapped.actions.length,
          learnedCount: mapped.learned.length,
          updateStatus: mapped.update.status,
          sentencesEn,
          sentencesTr,
          unknownFallback,
          minutesVal,
          secondsVal,
          beforeAfter,
          knownLabel,
          unknownLabel,
          filteredAlerts,
          overviewTop,
        }}));
        """
    )
    data = json.loads(out)
    assert data["enabled"] is True
    assert data["actionCount"] == 4
    assert data["learnedCount"] == 1
    assert data["updateStatus"] == "AVAILABLE"
    assert len(data["sentencesEn"]) == 12
    assert len(data["sentencesTr"]) == 12
    for code, text in data["sentencesEn"].items():
        assert text and "{" not in text, f"Unresolved placeholder in en sentence for {code}: {text}"
    for code, text in data["sentencesTr"].items():
        assert text and "{" not in text, f"Unresolved placeholder in tr sentence for {code}: {text}"
    assert data["unknownFallback"] == "Plain fallback sentence."
    assert data["minutesVal"] == "22.5 min"
    assert data["secondsVal"] == "45 s"
    assert data["beforeAfter"] == "15 min → 22.5 min"
    assert data["knownLabel"] == en["settings.key.limits.audit_pass_seconds"].removesuffix(" (seconds)")  # the value has the unit
    assert data["unknownLabel"] == "custom.unknown_key"
    assert data["filteredAlerts"] == ["1", "2", "4"]
    assert len(data["overviewTop"]) == 3


def test_a_failed_upkeep_action_never_reads_like_one_that_worked() -> None:
    """The journal said "it was recreated" beside the badge "Failed": the sentence follows the status."""
    en, tr = _read_catalog("en"), _read_catalog("tr")
    model = (UI_ROOT / "models" / "upkeep.js").read_text(encoding="utf-8")
    failed = re.findall(r'"(upkeep\.codeFailed\.[A-Za-z]+)"', model)
    assert len(failed) == 9
    for key in failed:
        worked = key.replace("codeFailed", "code")
        for catalog in (en, tr):
            assert catalog[key].strip() and catalog[key] != catalog[worked], key

    model_url = (UI_ROOT / "models" / "upkeep.js").as_uri()
    out = _run_node_module(
        f"""
        import fs from "node:fs";
        import {{ actionRowIcon, formatUpkeepActionSentence, learnedReason, resolveSettingLabel, showsBeforeAfter }}
          from {json.dumps(model_url)};
        const tr = JSON.parse(fs.readFileSync({json.dumps(str(UI_ROOT / "i18n" / "tr.json"))}, "utf8"));
        const translate = (key, params = {{}}) =>
          Object.entries(params).reduce((text, [name, value]) => text.replaceAll(`{{${{name}}}}`, value), tr[key] ?? key);
        const helpers = {{ translate, hasTranslation: (key) => key in tr, formatNumber: String }};
        const action = (status) => ({{ kind: "REPAIR", code: "holder_missing", subject: "semgrep", status }});
        const tune = {{ kind: "TUNE", code: "time_limit", status: "DONE", subject: "limits.audit_pass_seconds",
          before: {{ key: "limits.audit_pass_seconds", value: 900 }},
          after: {{ key: "limits.audit_pass_seconds", value: 1380 }} }};
        console.log(JSON.stringify({{
          done: formatUpkeepActionSentence(action("DONE"), helpers),
          failed: formatUpkeepActionSentence(action("FAILED"), helpers),
          icons: [actionRowIcon(action("DONE")), actionRowIcon(action("FAILED"))],
          tuned: formatUpkeepActionSentence(tune, helpers),
          label: resolveSettingLabel("limits.audit_pass_seconds", helpers),
          shows: [showsBeforeAfter(tune), showsBeforeAfter({{ code: "repo_moved" }})],
          reasons: [
            learnedReason({{ decidedBy: "rule", value: 1380, defaultValue: 900, reason: "raw" }}, helpers),
            learnedReason({{ decidedBy: "rule", value: 600, defaultValue: 900, reason: "raw" }}, helpers),
            learnedReason({{ decidedBy: "advisor", value: 3, defaultValue: 2, reason: "Kuyruk bekliyor." }}, helpers),
          ],
        }}));
        """
    )
    data = json.loads(out)
    assert "yeniden oluşturuldu" in data["done"] and "yeniden oluşturulamadı" in data["failed"]
    assert data["icons"] == ["check", "alert-triangle"]
    assert "(" not in data["label"]
    assert data["tuned"].count("15 dk") == 1 and data["tuned"].count("23 dk") == 1
    assert data["shows"] == [False, True]
    assert data["reasons"] == [tr["upkeep.learnedReasonRaised"], tr["upkeep.learnedReasonLowered"], "Kuyruk bekliyor."]


def test_a_failed_autostart_probe_reaches_the_engine_screen_as_unknown() -> None:
    """engine-a-4: the API's ``probe_failed`` is mapped into the view model, and the screen shows "unknown".

    Without the flag a failed probe read as "Not installed" and "Disabled", although the platform never answered.
    """
    status_model_url = (UI_ROOT / "status-model.js").as_uri()
    script = """
    import { mapStatusDocument } from __STATUS_MODEL__;
    const failed = { engine: { autostart: { platform: "linux", supported: false, installed: false,
                                            enabled: false, probe_failed: true } } };
    const answered = { engine: { autostart: { platform: "windows", supported: true, installed: true,
                                              enabled: false } } };
    console.log(JSON.stringify({ failed: mapStatusDocument(failed).engine.autostart,
                                 answered: mapStatusDocument(answered).engine.autostart }));
    """.replace("__STATUS_MODEL__", json.dumps(status_model_url))
    result = json.loads(_run_node_module(script))

    assert result["failed"]["probeFailed"] is True
    # An answer that carries no flag is an answer that came back: nothing says the probe failed.
    assert result["answered"]["probeFailed"] is False

    engine_src = (UI_ROOT / "screens" / "engine.js").read_text(encoding="utf-8")
    assert "autostart.probeFailed" in engine_src
    assert 'badge(t("common.unknown")' in engine_src


def test_a_module_imports_every_shared_function_it_calls() -> None:
    """A call to a name nobody imported throws only when that line runs: a new installation's Overview was empty.

    The names are the ones another module of the GUI exports, so a browser function or a local one is never meant.
    """
    sources = {path: path.read_text(encoding="utf-8") for path in sorted(UI_ROOT.rglob("*.js"))}
    exported: set[str] = set()
    for text in sources.values():
        exported |= set(re.findall(r"^export (?:async )?(?:function|const|class) ([A-Za-z_$][\w$]*)", text, re.MULTILINE))
    missing = []
    for path, text in sources.items():
        code = re.sub(r"/\*.*?\*/", " ", text, flags=re.DOTALL)
        code = re.sub(r"(?<![:\w\"'`])//[^\n]*", " ", code)
        known = set(re.findall(r"\b(?:function|class|const|let|var) ([A-Za-z_$][\w$]*)", code))
        for names in re.findall(r"\b(?:import|const|let)\s*\{([^}]*)\}", code):
            known |= {re.split(r"\s+as\s+|:|=", name.strip())[-1].strip() for name in names.split(",")}
            known |= {re.split(r"\s+as\s+|:|=", name.strip())[0].strip() for name in names.split(",")}
        called = set(re.findall(r"(?<![.\w$])([A-Za-z_$][\w$]*)\s*\(", code))
        for name in sorted((called & exported) - known):
            if not re.search(rf"[(,{{]\s*{re.escape(name)}\s*[,)}}=]", code):  # a parameter of that name
                missing.append(f"{path.relative_to(UI_ROOT).as_posix()}: {name}")
    assert missing == []


# --- shared parts, mounted on the small DOM of gui_fake_dom.mjs -------------------------------------------------------

_ADVISOR_PANEL = """
const { renderAdvisorPanel } = await load("components/advisor-panel.js");
const panel = renderAdvisorPanel({ initialRoute: { name: "overview", params: {} }, initialOpen: true });
document.body.append(panel.element);
await settle(100);
"""

_ADVISOR_ROUTES = """(url) => {
  if (url === "/ui/api/advisor/state") {
    globalThis.stateReads = (globalThis.stateReads || 0) + 1;
    if (globalThis.stateReads === 1 && __FAIL_FIRST__) return { status: 500, body: {} };
    return { body: { configured: __READY__, panel_supported: __READY__, backend: "claude" } };
  }
  if (url === "/ui/api/advisor/conversations") {
    return { body: { conversations: [{ id: "c1", title: "First", updated_at: "2026-12-24T10:00:00Z" }] } };
  }
  if (url === "/ui/api/advisor/conversations/c1") return { body: { id: "c1", title: "First", turns: [] } };
  return { body: {} };
}"""


def _advisor_routes(*, ready: bool = True, fail_first: bool = False) -> str:
    return _ADVISOR_ROUTES.replace("__READY__", json.dumps(ready)).replace("__FAIL_FIRST__", json.dumps(fail_first))


def test_a_good_poll_after_a_failed_first_load_loads_the_advisor_panel() -> None:
    data = run_dom(
        _ADVISOR_PANEL
        + """
const failed = panel.element.querySelectorAll(".agm-banner").length;
document.dispatchEvent({ type: "visibilitychange" });
await settle(100);
emit({ failed, after: panel.element.querySelectorAll(".agm-banner").length,
  listed: requests.filter((r) => r.url === "/ui/api/advisor/conversations").length });
""",
        routes=_advisor_routes(fail_first=True),
    )
    assert data == {"failed": 1, "after": 0, "listed": 1}


def test_leaving_a_conversation_rename_returns_to_its_rename_button() -> None:
    data = run_dom(
        _ADVISOR_PANEL
        + """
panel.element.querySelector(".agm-advisor-menu-btn").click();
const rename = () => panel.element.querySelector("[data-rename-id]");
rename().click();
await settle();
panel.element.querySelector(".agm-advisor-rename-row").querySelectorAll("button").at(-1).click();
emit({ cancelled: document.activeElement === rename() });
""",
        routes=_advisor_routes(),
    )
    assert data == {"cancelled": True}


def test_an_unconfigured_advisor_panel_points_to_settings() -> None:
    data = run_dom(
        _ADVISOR_PANEL
        + """
emit(panel.element.querySelectorAll("button").map((b) => b.textContent));
""",
        routes=_advisor_routes(ready=False),
    )
    assert _read_catalog("en")["advisor.openSettings"] in data
    for language, place in (("en", "Settings > Advisor"), ("tr", "Ayarlar > Danışman")):
        catalog = _read_catalog(language)
        for key in ("advisor.unconfiguredBody", "advisor.unsupportedBody", "advisor.errorNoAdvisor"):
            assert place in catalog[key], (language, key)


def test_the_session_overlay_takes_the_keyboard_from_an_open_dialog_and_closes_the_alerts() -> None:
    data = run_dom(
        """
const { dialog } = await load("components/dialog.js");
const { isTopModal } = await load("components/modal-stack.js");
const { renderSignIn } = await load("screens/sign-in.js");
const { renderAlertsBell } = await load("components/alerts-popover.js");
const api = await load("api.js");
const bell = renderAlertsBell({ alertsStore: { subscribe: () => () => {}, getState: () => ({ alerts: [] }),
  refresh() {} } });
document.body.append(bell.element);
bell.element.querySelector(".agm-alert-bell-btn").click();
const popoverShut = () => bell.element.querySelector(".agm-alerts-popover").classList.contains("agm-hidden");
const wasShut = popoverShut();
await api.getStatus().catch(() => {});
const shutAfterSessionEnd = popoverShut();

const dlg = dialog("Title", "Body", []);
dlg.open();
const signIn = renderSignIn({ overlay: true, onSuccess() {} });
document.body.append(signIn.element);
const covered = isTopModal(dlg);
document.dispatchEvent({ type: "keydown", key: "Escape" });
const survives = dlg.isConnected;
signIn.destroy();
emit({ wasShut, shutAfterSessionEnd, covered, survives, back: isTopModal(dlg) });
""",
        routes='(url) => url === "/api/v1/status" ? { status: 401, body: {} } : undefined',
    )
    assert data == {"wasShut": False, "shutAfterSessionEnd": True, "covered": False, "survives": True, "back": True}


def test_expanding_an_alert_keeps_the_focus_on_its_toggle() -> None:
    data = run_dom(
        """
const { renderAlertList } = await load("components/alert-list.js");
const { mapAlertsDocument } = await load("models/alerts.js");
const list = renderAlertList({ variant: "page" });
document.body.append(list.element);
const { alerts } = mapAlertsDocument({ alerts: [
  { id: "a1", severity: "warning", code: "x", title: "One" },
  { id: "a2", severity: "warning", code: "y", title: "Two" }] });
list.update({ alerts, loading: false, error: false });
const toggle = () => list.element.querySelectorAll(".agm-alert-item-toggle")[1];
toggle().click();
const expanded = document.activeElement === toggle();
list.update({ alerts, loading: false, error: false });
emit({ rows: list.element.querySelectorAll(".agm-alert-item").length, expanded,
  afterStoreUpdate: document.activeElement === toggle() });
"""
    )
    assert data == {"rows": 2, "expanded": True, "afterStoreUpdate": True}
