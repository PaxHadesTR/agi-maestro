"""``UI-RUNTIME``: the browser, the crawl, the flows and their findings (ADR 0017 §2, §4).

Hermetic: the runner is imported as a module and driven with a fake ``playwright`` object (no real Chromium), the
check runs against a fake ``DockerRunner`` and a fake bounded reader (no real container), the asset download goes
through a fake HTTP opener (no network), and the findings are seeded through the check's own document. No test starts
Docker, a browser, a download or a network call.
"""

from __future__ import annotations

import base64
import hashlib
import io
import json
import os
import subprocess
import sys
import tarfile
import time
import zipfile
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import apply_policy, audit_catalog, cli, paths, review, sarif, tool_runner  # noqa: E402
from agi_maestro.audit_catalog import apply_checks_spec, resolve_profile  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.runtime_context import ui_assets, ui_check, ui_findings, ui_runner  # noqa: E402
from agi_maestro.runtime_signals.pipeline import ExtractedSignature  # noqa: E402

PROJECT = "svc"
RUN_ID = "RUN-1"
COMMIT = "d" * 40
IMAGE_ID = "sha256:" + "a" * 64
AXE_BYTES = b"// axe-core 4.14.1\nwindow.axe = { run: () => ({ violations: [] }) };\n"
BASE_URL = "http://app:8000"
# The manifest `_install_assets` writes and the hashes the fake Docker answers the volume verification with: the two
# must agree, or the check stops before the browser runs.
SITE_MANIFEST = {"playwright/__init__.py": "a" * 64}


# --- fixtures ---------------------------------------------------------------------------------------------------------

@pytest.fixture(autouse=True)
def _fresh_catalog(monkeypatch: pytest.MonkeyPatch) -> Any:
    """The catalog is cached in the module, and the user's ``config.toml`` is never read."""
    monkeypatch.setattr(paths, "load_config", lambda *args, **kwargs: {})
    audit_catalog.clear_cache()
    yield
    audit_catalog.clear_cache()


@pytest.fixture(autouse=True)
def _reset_cli_state() -> Any:
    """`cli.JSON_MODE` and `cli._DOCUMENT_PRINTED` are process state: never let one test reach the next."""
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


# --- the fake browser -------------------------------------------------------------------------------------------------

class FakeResponse:
    def __init__(self, url: str, status: int) -> None:
        self.url = url
        self.status = status


class FakeConsole:
    def __init__(self, kind: str, text: str) -> None:
        self.type = kind
        self._text = text

    def text(self) -> str:
        return self._text


class FakeError:
    def __init__(self, message: str) -> None:
        self.message = message


class FakeRoute:
    def __init__(self) -> None:
        self.aborted = False
        self.continued = False

    def abort(self) -> None:
        self.aborted = True

    def continue_(self) -> None:
        self.continued = True


class FakeRequest:
    def __init__(self, url: str) -> None:
        self.url = url


class FakePage:
    """One page of the fake site: its status, its responses, its console messages, its errors and its links."""

    def __init__(self, site: "FakeSite", url: str = "about:blank") -> None:
        self.site = site
        self.url = url
        self.handlers: dict[str, Any] = {}
        self.closed = False

    def on(self, event: str, handler: Any) -> None:
        self.handlers[event] = handler

    def goto(self, url: str, wait_until: str | None = None, timeout: int | None = None) -> Any:
        self.site.gotos.append(url)
        page = self.site.pages.get(url)
        if page is None:
            raise RuntimeError(f"no such page: {url}")
        self.url = url
        for entry in page.get("responses", []):
            self.handlers["response"](FakeResponse(entry["url"], entry["status"]))
        for entry in page.get("console", []):
            self.handlers["console"](FakeConsole(entry["type"], entry["text"]))
        for message in page.get("errors", []):
            self.handlers["pageerror"](FakeError(message))
        return FakeResponse(url, int(page.get("status", 200)))

    def wait_for_load_state(self, state: str, timeout: int | None = None) -> None:
        return None

    def evaluate(self, script: str) -> Any:
        if "querySelectorAll" in script:
            return list(self.site.links.get(self.url, []))
        if "axe.run" in script:
            return {"violations": list(self.site.axe.get(self.url, []))}
        return None

    def add_script_tag(self, path: str | None = None) -> None:
        self.site.axe_paths.append(path)

    def click(self, selector: str, timeout: int | None = None) -> None:
        if selector in self.site.fail_clicks:
            raise RuntimeError("the element is not clickable")

    def fill(self, selector: str, value: str, timeout: int | None = None) -> None:
        self.site.fills.append((selector, value))

    def press(self, selector: str, key: str, timeout: int | None = None) -> None:
        self.site.presses.append((selector, key))

    def screenshot(self, type: str | None = None) -> bytes:
        return b"\x89PNG\r\n\x1a\n" + b"x" * 16

    def close(self) -> None:
        self.closed = True


class FakeContext:
    def __init__(self, site: "FakeSite") -> None:
        self.site = site
        self.routes: list[tuple[str, Any]] = []

    def route(self, pattern: str, handler: Any) -> None:
        self.routes.append((pattern, handler))

    def new_page(self) -> FakePage:
        return FakePage(self.site)


class FakeBrowser:
    def __init__(self, site: "FakeSite") -> None:
        self.site = site
        self.closed = False

    def new_context(self) -> FakeContext:
        return FakeContext(self.site)

    def close(self) -> None:
        self.closed = True


class FakeChromium:
    def __init__(self, site: "FakeSite") -> None:
        self.site = site

    def launch(self, headless: bool = True, args: Any = None) -> FakeBrowser:
        self.site.launches.append({"headless": headless, "args": list(args or [])})
        return FakeBrowser(self.site)


class FakeManager:
    def __init__(self, site: "FakeSite") -> None:
        self.site = site

    def __enter__(self) -> "FakeManager":
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False

    @property
    def chromium(self) -> FakeChromium:
        return FakeChromium(self.site)


class FakePlaywright:
    """The ``playwright`` module as the runner uses it: one ``sync_playwright`` context manager."""

    def __init__(self, site: "FakeSite") -> None:
        self.site = site

    def sync_playwright(self) -> FakeManager:
        return FakeManager(self.site)


class FakeSite:
    """A scripted site: per URL its status, responses, console messages, errors, links and axe violations."""

    def __init__(
        self,
        *,
        pages: dict[str, dict[str, Any]] | None = None,
        links: dict[str, list[str]] | None = None,
        axe: dict[str, list[dict[str, Any]]] | None = None,
        fail_clicks: tuple[str, ...] = (),
    ) -> None:
        self.pages = dict(pages or {})
        self.links = dict(links or {})
        self.axe = dict(axe or {})
        self.fail_clicks = set(fail_clicks)
        self.gotos: list[str] = []
        self.launches: list[dict[str, Any]] = []
        self.axe_paths: list[str | None] = []
        self.fills: list[tuple[str, str]] = []
        self.presses: list[tuple[str, str]] = []


def _job(**overrides: Any) -> dict[str, Any]:
    job: dict[str, Any] = {
        "base_url": BASE_URL,
        "start_path": "/",
        "depth": 2,
        "max_pages": 30,
        "max_query_variants": 5,
        "page_timeout_ms": 15000,
        "network_quiet_ms": 2000,
        "flows": [],
        "axe_path": "/agimaestro/axe.min.js",
        "screenshots": False,
    }
    job.update(overrides)
    return job


def _run(site: FakeSite, **overrides: Any) -> dict[str, Any]:
    return ui_runner.run_job(_job(**overrides), FakePlaywright(site))


# --- the runner: the crawl --------------------------------------------------------------------------------------------

def test_the_runner_launches_chromium_headless_with_no_sandbox() -> None:
    site = FakeSite(pages={f"{BASE_URL}/": {"status": 200}})

    _run(site)

    assert site.launches == [{"headless": True, "args": ["--no-sandbox"]}]
    # `--disable-dev-shm-usage` is never passed: the container gets a bounded /dev/shm.
    assert "--disable-dev-shm-usage" not in site.launches[0]["args"]


def test_the_runner_crawls_within_its_depth_and_page_bounds() -> None:
    site = FakeSite(
        pages={
            f"{BASE_URL}/": {"status": 200},
            f"{BASE_URL}/a": {"status": 200},
            f"{BASE_URL}/a/b": {"status": 200},
            f"{BASE_URL}/a/b/c": {"status": 200},
        },
        links={
            f"{BASE_URL}/": ["/a"],
            f"{BASE_URL}/a": ["/a/b"],
            f"{BASE_URL}/a/b": ["/a/b/c"],
        },
    )

    document = _run(site, depth=2)

    # Depth 2 means the start page, its links and their links: `/a/b/c` is one level too far.
    assert document["pages"] == ["/", "/a", "/a/b"]
    assert f"{BASE_URL}/a/b/c" not in site.gotos


def test_the_runner_stops_at_its_page_cap() -> None:
    links = [f"/p{index}" for index in range(10)]
    pages = {f"{BASE_URL}/": {"status": 200}}
    pages.update({f"{BASE_URL}{link}": {"status": 200} for link in links})
    site = FakeSite(pages=pages, links={f"{BASE_URL}/": links})

    document = _run(site, max_pages=3)

    assert len(document["pages"]) == 3


def test_the_runner_flags_a_page_cap_that_left_pages_unvisited() -> None:
    links = [f"/p{index}" for index in range(10)]
    pages = {f"{BASE_URL}/": {"status": 200}}
    pages.update({f"{BASE_URL}{link}": {"status": 200} for link in links})
    capped = FakeSite(pages=pages, links={f"{BASE_URL}/": links})

    capped_document = _run(capped, max_pages=3)

    assert capped_document["page_capped"] is True
    # A crawl whose queue drains visited every page it found: nothing was left unvisited.
    drained = _run(FakeSite(pages=pages, links={f"{BASE_URL}/": links[:2]}), max_pages=30)
    assert drained["page_capped"] is False


def test_a_job_with_pages_visits_exactly_those_and_follows_no_link() -> None:
    site = FakeSite(
        pages={
            f"{BASE_URL}/a": {"status": 200},
            f"{BASE_URL}/b": {"status": 200},
            f"{BASE_URL}/c": {"status": 200},
        },
        links={f"{BASE_URL}/a": ["/c"]},
    )

    document = _run(site, pages=["/a", "/b"], depth=2)

    # The listed pages replace the crawl, and a job with pages follows no link whatever its depth says.
    assert document["pages"] == ["/a", "/b"]
    assert f"{BASE_URL}/c" not in site.gotos


def test_a_job_with_no_crawl_visits_no_page_and_runs_only_the_flows() -> None:
    site = FakeSite(
        pages={
            f"{BASE_URL}/": {"status": 200, "errors": ["the start page raised"]},
            f"{BASE_URL}/login": {"status": 200},
        },
        links={f"{BASE_URL}/": ["/login"]},
    )

    document = _run(
        site,
        crawl=False,
        flows=[{"name": "sign-in", "start": "/login", "steps": [{"expect_status": 200}], "timeout": 30}],
    )

    # No page is visited and no link is followed: the run is exactly the listed flows, so the start page's own
    # page error is never seen (an empty page list is "no page", never "crawl").
    assert document["pages"] == []
    assert document["page_statuses"] == {}
    assert site.gotos == [f"{BASE_URL}/login"]
    assert document["hits"] == []


def test_the_runner_job_document_keeps_the_crawl_off() -> None:
    document = ui_runner.job_document(_job(crawl=False))

    assert document["crawl"] is False
    assert document["pages"] == []
    assert document["depth"] == 0


def test_the_runner_job_document_crawls_by_default() -> None:
    document = ui_runner.job_document(_job())

    assert document["crawl"] is True
    assert document["depth"] == 2


def test_the_runner_records_each_listed_page_s_status() -> None:
    site = FakeSite(
        pages={
            f"{BASE_URL}/a": {"status": 200},
            f"{BASE_URL}/b": {"status": 404},
        }
    )

    document = _run(site, pages=["/a", "/b"])

    assert document["page_statuses"] == {"/a": 200, "/b": 404}


def test_the_runner_records_a_page_that_cannot_be_loaded() -> None:
    site = FakeSite(pages={f"{BASE_URL}/a": {"status": 200}})

    document = _run(site, pages=["/a", "/missing"])

    assert document["pages"] == ["/a", "/missing"]
    assert document["page_statuses"] == {"/a": 200, "/missing": None}


def test_every_hit_carries_the_container_clock() -> None:
    site = FakeSite(
        pages={
            f"{BASE_URL}/": {
                "status": 200,
                "responses": [{"url": f"{BASE_URL}/checkout", "status": 500}],
                "console": [{"type": "error", "text": "boom"}],
            }
        }
    )
    before = int(time.time() * 1000)

    document = _run(site)

    after = int(time.time() * 1000)
    assert len(document["hits"]) == 2
    for hit in document["hits"]:
        assert isinstance(hit["at"], int)
        assert before <= hit["at"] <= after


def test_the_runner_drops_the_fragment_and_keeps_five_query_variants() -> None:
    links = ["/search?q=1#top", "/search?q=2", "/search?q=3", "/search?q=4", "/search?q=5", "/search?q=6"]
    pages = {f"{BASE_URL}/": {"status": 200}}
    pages.update({f"{BASE_URL}{link.split('#')[0]}": {"status": 200} for link in links})
    site = FakeSite(pages=pages, links={f"{BASE_URL}/": links})

    document = _run(site)

    # The fragment is dropped, so `/search?q=1#top` is `/search?q=1`; the sixth variant is not visited.
    assert document["pages"].count("/search") == 5
    assert f"{BASE_URL}/search?q=6" not in site.gotos
    assert f"{BASE_URL}/search?q=1" in site.gotos


def test_the_runner_aborts_every_cross_origin_request() -> None:
    site = FakeSite(pages={f"{BASE_URL}/": {"status": 200}})
    context = FakeContext(site)
    run = ui_runner._Run(ui_runner.job_document(_job()), FakePlaywright(site))
    run._crawl(context)

    pattern, handler = context.routes[0]
    assert pattern == "**/*"
    same = FakeRoute()
    handler(same, FakeRequest(f"{BASE_URL}/static/app.js"))
    other = FakeRoute()
    handler(other, FakeRequest("https://cdn.example.invalid/lib.js"))

    assert same.continued is True and same.aborted is False
    assert other.aborted is True and other.continued is False


def test_the_runner_never_reports_a_4xx() -> None:
    site = FakeSite(
        pages={
            f"{BASE_URL}/": {
                "status": 200,
                "responses": [
                    {"url": f"{BASE_URL}/missing", "status": 404},
                    {"url": f"{BASE_URL}/forbidden", "status": 403},
                ],
            }
        }
    )

    document = _run(site)

    assert document["hits"] == []


def test_the_runner_collects_5xx_page_errors_console_errors_and_a11y() -> None:
    site = FakeSite(
        pages={
            f"{BASE_URL}/": {
                "status": 200,
                "responses": [{"url": f"{BASE_URL}/checkout", "status": 500}],
                "console": [{"type": "error", "text": "Uncaught TypeError: x is undefined"}],
                "errors": ["ReferenceError: y is not defined"],
            }
        },
        axe={
            f"{BASE_URL}/": [
                {
                    "id": "button-name",
                    "impact": "critical",
                    "nodes": [{"target": ["#go"]}, {"target": ["#stop"]}],
                },
                {"id": "color-contrast", "impact": "minor", "nodes": [{"target": ["p"]}]},
            ]
        },
    )

    document = _run(site)

    kinds = sorted(hit["kind"] for hit in document["hits"])
    assert kinds == ["a11y", "a11y", "console_error", "http_5xx", "page_error"]
    five = next(hit for hit in document["hits"] if hit["kind"] == "http_5xx")
    assert five["route"] == "/checkout" and five["status"] == 500 and five["where"] == "/"
    a11y = [hit for hit in document["hits"] if hit["kind"] == "a11y"]
    assert {hit["selector"] for hit in a11y} == {"#go", "#stop"}
    assert all(hit["rule"] == "button-name" and hit["impact"] == "critical" for hit in a11y)
    assert site.axe_paths == ["/agimaestro/axe.min.js"]


def test_the_runner_keeps_only_critical_and_serious_violations() -> None:
    site = FakeSite(
        pages={f"{BASE_URL}/": {"status": 200}},
        axe={
            f"{BASE_URL}/": [
                {"id": "image-alt", "impact": "critical", "nodes": [{"target": ["img"]}]},
                {"id": "label", "impact": "serious", "nodes": [{"target": ["input"]}]},
                {"id": "region", "impact": "moderate", "nodes": [{"target": ["div"]}]},
                {"id": "duplicate-id", "impact": "minor", "nodes": [{"target": ["span"]}]},
            ]
        },
    )

    document = _run(site)

    assert sorted(hit["rule"] for hit in document["hits"]) == ["image-alt", "label"]


def test_the_runner_caps_the_hits_and_the_message_length() -> None:
    responses = [{"url": f"{BASE_URL}/p{index}", "status": 500} for index in range(ui_runner.MAX_HITS + 50)]
    site = FakeSite(
        pages={
            f"{BASE_URL}/": {
                "status": 200,
                "responses": responses,
                "console": [{"type": "error", "text": "x" * (ui_runner.MAX_MESSAGE_CHARS + 500)}],
            }
        }
    )

    document = _run(site)

    assert len(document["hits"]) == ui_runner.MAX_HITS
    assert document["truncated"] is True
    assert all(len(hit.get("message") or "") <= ui_runner.MAX_MESSAGE_CHARS for hit in document["hits"])


def test_the_runner_returns_screenshots_only_when_asked() -> None:
    site = FakeSite(
        pages={
            f"{BASE_URL}/": {
                "status": 200,
                "console": [{"type": "error", "text": "Uncaught TypeError: x is undefined"}],
            }
        }
    )

    assert _run(site)["screenshots"] == []
    document = _run(site, screenshots=True)

    assert len(document["screenshots"]) == 1
    assert document["screenshots"][0]["where"] == "/"
    assert base64.b64decode(document["screenshots"][0]["png_base64"]).startswith(b"\x89PNG")


def test_a_page_that_produced_no_hit_keeps_no_screenshot() -> None:
    site = FakeSite(
        pages={
            f"{BASE_URL}/": {"status": 200},
            f"{BASE_URL}/clean": {"status": 200},
            f"{BASE_URL}/broken": {"status": 200, "console": [{"type": "error", "text": "boom"}]},
        },
        links={f"{BASE_URL}/": ["/clean", "/broken"]},
    )

    document = _run(site, screenshots=True)

    # Only the page that produced a hit is captured: a hit-free crawl writes nothing.
    assert [entry["where"] for entry in document["screenshots"]] == ["/broken"]


def test_a_flow_keeps_a_screenshot_only_when_it_produced_a_hit() -> None:
    site = FakeSite(
        pages={
            f"{BASE_URL}/": {"status": 200},
            f"{BASE_URL}/clean": {"status": 200},
            f"{BASE_URL}/broken": {"status": 200, "errors": ["TypeError: nope"]},
        }
    )
    flows = [
        {"name": "clean", "start": "/clean", "steps": [{"expect_status": 200}], "timeout": 30},
        {"name": "broken", "start": "/broken", "steps": [{"expect_status": 200}], "timeout": 30},
    ]

    document = _run(site, flows=flows, screenshots=True)

    assert [entry["where"] for entry in document["screenshots"]] == ["flow:broken"]


# --- the runner: the flows --------------------------------------------------------------------------------------------

def test_a_flow_runs_its_steps_and_reports_a_failed_step() -> None:
    site = FakeSite(
        pages={f"{BASE_URL}/": {"status": 200}, f"{BASE_URL}/login": {"status": 200}},
        fail_clicks=("#submit",),
    )
    flows = [
        {
            "name": "sign-in",
            "start": "/login",
            "steps": [
                {"fill": {"selector": "#user", "value": "owner"}},
                {"click": "#submit"},
                {"expect_status": 200},
            ],
            "timeout": 30,
        }
    ]

    document = _run(site, flows=flows)

    assert site.fills == [("#user", "owner")]
    failed = [hit for hit in document["hits"] if hit["kind"] == "flow_failed"]
    assert len(failed) == 1
    assert failed[0]["where"] == "flow:sign-in"
    assert failed[0]["selector"] == "flow:sign-in:2"
    # The message names the step index and kind, never the page text.
    assert failed[0]["message"] == "step 2 (click) failed"


def test_a_flow_status_mismatch_is_a_flow_status_hit() -> None:
    site = FakeSite(
        pages={f"{BASE_URL}/": {"status": 200}, f"{BASE_URL}/checkout": {"status": 500}}
    )
    flows = [
        {
            "name": "checkout",
            "start": "/checkout",
            "steps": [{"expect_status": 200}],
            "timeout": 30,
        }
    ]

    document = _run(site, flows=flows)

    status = [hit for hit in document["hits"] if hit["kind"] == "flow_status"]
    assert len(status) == 1
    assert status[0]["where"] == "flow:checkout"
    assert status[0]["selector"] == "flow:checkout:1"
    assert status[0]["status"] == 500


def test_a_flow_collects_the_same_errors_as_the_crawl() -> None:
    site = FakeSite(
        pages={
            f"{BASE_URL}/": {"status": 200},
            f"{BASE_URL}/cart": {
                "status": 200,
                "console": [{"type": "error", "text": "boom"}],
                "errors": ["TypeError: nope"],
            },
        }
    )
    flows = [{"name": "cart", "start": "/cart", "steps": [{"expect_status": 200}], "timeout": 30}]

    document = _run(site, flows=flows)

    kinds = sorted(hit["kind"] for hit in document["hits"])
    assert kinds == ["console_error", "page_error"]
    assert all(hit["where"] == "flow:cart" for hit in document["hits"])


def test_the_runner_refuses_an_absolute_flow_start() -> None:
    with pytest.raises(ui_runner.JobError, match="relative path"):
        ui_runner.job_document(
            _job(flows=[{"name": "x", "start": "https://evil.invalid/", "steps": [{"expect_status": 200}]}])
        )


def test_the_runner_refuses_a_step_with_two_kinds() -> None:
    with pytest.raises(ui_runner.JobError, match="exactly one"):
        ui_runner.job_document(
            _job(
                flows=[
                    {
                        "name": "x",
                        "start": "/",
                        "steps": [{"click": "#a", "press": {"selector": "#a", "key": "Enter"}}],
                    }
                ]
            )
        )


# --- the assets -------------------------------------------------------------------------------------------------------

def _tarball(member: str, payload: bytes) -> bytes:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        info = tarfile.TarInfo(member)
        info.size = len(payload)
        archive.addfile(info, io.BytesIO(payload))
    return buffer.getvalue()


def _wheel(members: dict[str, tuple[bytes, int]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, (payload, mode) in members.items():
            info = zipfile.ZipInfo(name)
            info.external_attr = (mode & 0xFFFF) << 16
            archive.writestr(info, payload)
    return buffer.getvalue()


class _FakeResponse:
    def __init__(self, payload: bytes) -> None:
        self.payload = payload
        self.reads = 0

    def __enter__(self) -> "_FakeResponse":
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False

    def geturl(self) -> str:
        return "https://example.invalid/asset"

    def read(self, size: int = -1) -> bytes:
        self.reads += 1
        if self.reads > 1:
            return b""
        return self.payload


class FakeOpener:
    """A fake HTTP opener: one URL's bytes, or an error, and a record of every request."""

    def __init__(self, payload: bytes = b"", *, error: Exception | None = None) -> None:
        self.payload = payload
        self.error = error
        self.urls: list[str] = []

    def open(self, request: Any, timeout: float | None = None) -> Any:
        self.urls.append(str(getattr(request, "full_url", request)))
        if self.error is not None:
            raise self.error
        return _FakeResponse(self.payload)


def _file_asset(payload: bytes, member: str = "package/axe.min.js") -> tool_runner.ToolAsset:
    tarball = _tarball(member, payload)
    return tool_runner.ToolAsset(
        name="axe-core",
        version="4.14.1",
        url="https://registry.npmjs.org/axe-core/-/axe-core-4.14.1.tgz",
        sha256=hashlib.sha256(tarball).hexdigest(),
        kind=tool_runner.ASSET_FILE,
        member=member,
        member_sha256=hashlib.sha256(payload).hexdigest(),
    )


def test_the_asset_download_checks_both_digests_and_writes_the_member(tmp_path: Path) -> None:
    asset = _file_asset(AXE_BYTES)
    opener = FakeOpener(_tarball("package/axe.min.js", AXE_BYTES))

    error = tool_runner.download_asset(asset, tmp_path, opener=opener)

    assert error is None
    assert tool_runner.asset_path(tmp_path, asset).read_bytes() == AXE_BYTES
    assert opener.urls == [asset.url]
    assert tool_runner.verify_asset(tmp_path, asset) is None


def test_the_asset_download_refuses_a_tarball_mismatch_and_writes_nothing(tmp_path: Path) -> None:
    asset = _file_asset(AXE_BYTES)
    other = _tarball("package/axe.min.js", b"something else")

    error = tool_runner.download_asset(asset, tmp_path, opener=FakeOpener(other))

    assert error is not None and asset.sha256 in error
    assert not tool_runner.asset_path(tmp_path, asset).exists()


def test_the_asset_download_refuses_a_member_mismatch_with_both_digests(tmp_path: Path) -> None:
    asset = _file_asset(AXE_BYTES)
    tampered = _tarball("package/axe.min.js", b"tampered")
    # The tarball's own digest is the pin, so a tampered member is caught by the member's digest.
    asset = tool_runner.ToolAsset(
        name=asset.name,
        version=asset.version,
        url=asset.url,
        sha256=hashlib.sha256(tampered).hexdigest(),
        kind=asset.kind,
        member=asset.member,
        member_sha256=asset.member_sha256,
    )

    error = tool_runner.download_asset(asset, tmp_path, opener=FakeOpener(tampered))

    assert error is not None
    assert asset.member_sha256 in error
    assert hashlib.sha256(b"tampered").hexdigest() in error
    assert not tool_runner.asset_path(tmp_path, asset).exists()


def test_the_asset_download_is_https_only(tmp_path: Path) -> None:
    asset = tool_runner.ToolAsset(
        name="axe-core", version="4.14.1", url="http://example.invalid/a.tgz", sha256="a" * 64
    )

    error = tool_runner.download_asset(asset, tmp_path, opener=FakeOpener(b"x"))

    assert error is not None and "HTTPS" in error


def test_the_asset_download_is_bounded(tmp_path: Path) -> None:
    asset = _file_asset(AXE_BYTES)
    oversized = b"x" * (tool_runner.MAX_ASSET_BYTES + 1)

    error = tool_runner.download_asset(asset, tmp_path, opener=FakeOpener(oversized))

    assert error is not None and "larger than" in error


def test_the_member_must_be_a_regular_file(tmp_path: Path) -> None:
    buffer = io.BytesIO()
    with tarfile.open(fileobj=buffer, mode="w:gz") as archive:
        info = tarfile.TarInfo("package/axe.min.js")
        info.type = tarfile.SYMTYPE
        info.linkname = "/etc/passwd"
        archive.addfile(info)
    data = buffer.getvalue()
    asset = tool_runner.ToolAsset(
        name="axe-core",
        version="4.14.1",
        url="https://example.invalid/a.tgz",
        sha256=hashlib.sha256(data).hexdigest(),
        kind=tool_runner.ASSET_FILE,
        member="package/axe.min.js",
        member_sha256="b" * 64,
    )

    error = tool_runner.download_asset(asset, tmp_path, opener=FakeOpener(data))

    assert error is not None and "not a regular file" in error


def test_the_wheel_extraction_refuses_absolute_and_dotdot_members(tmp_path: Path) -> None:
    for name in ("/etc/passwd", "../escape.py", "a/../../b.py", "C:/windows/x.py"):
        wheel = tmp_path / "bad.whl"
        wheel.write_bytes(_wheel({name: (b"x", 0o644)}))
        with pytest.raises(ui_assets.UiAssetError, match="refused"):
            ui_assets.extract_wheels([wheel], tmp_path / "out")


def test_the_wheel_extraction_keeps_only_the_executable_bit(tmp_path: Path) -> None:
    wheel = tmp_path / "good.whl"
    wheel.write_bytes(
        _wheel(
            {
                "playwright/__init__.py": (b"x = 1\n", 0o644),
                "playwright/driver/node": (b"#!/bin/sh\n", 0o755),
            }
        )
    )

    manifest = ui_assets.extract_wheels([wheel], tmp_path / "out")

    assert sorted(manifest) == ["playwright/__init__.py", "playwright/driver/node"]
    assert manifest["playwright/driver/node"] == hashlib.sha256(b"#!/bin/sh\n").hexdigest()
    if os.name != "nt":
        # Windows has no executable bit: `os.chmod` only toggles the read-only flag there.
        assert os.stat(tmp_path / "out" / "playwright" / "driver" / "node").st_mode & 0o777 == 0o755
        assert os.stat(tmp_path / "out" / "playwright" / "__init__.py").st_mode & 0o777 == 0o644


def test_the_volume_populate_argv_is_the_fixed_script_with_no_network_and_no_repository_mount() -> None:
    from agi_maestro import ci_check

    runtime = ci_check.DockerRuntime(command=["docker"], translate_paths=False, server_version="29.0")

    argv = ui_assets.populate_argv(
        runtime, IMAGE_ID, Path("staging"), "agimaestro-asset-playwright-py-1.65.3"
    )

    assert argv[:2] == ["run", "--rm"]
    assert "--network" in argv and argv[argv.index("--network") + 1] == "none"
    assert "--cap-drop=ALL" in argv
    assert "no-new-privileges:true" in argv
    assert "--read-only" in argv
    assert argv[argv.index("--entrypoint") + 1] == "sh"
    assert argv[-2:] == ["-c", ui_assets.POPULATE_SCRIPT]
    assert ui_assets.POPULATE_SCRIPT == (
        "cp -R /src/. /dst/ && chmod -R a+rX /dst && chmod 755 /dst/playwright/driver/node"
    )
    # The only mounts are the staging directory and the volume: no repository, no Docker socket.
    mounts = [argv[index + 1] for index, token in enumerate(argv) if token == "-v"]
    assert mounts == ["staging:/src:ro", "agimaestro-asset-playwright-py-1.65.3:/dst"]


def test_the_verify_argv_hashes_the_volume_read_only_with_no_network() -> None:
    from agi_maestro import ci_check

    runtime = ci_check.DockerRuntime(command=["docker"], translate_paths=False, server_version="29.0")

    argv = ui_assets.verify_argv(runtime, IMAGE_ID, "vol")

    assert argv[argv.index("--network") + 1] == "none"
    assert "--cap-drop=ALL" in argv
    assert argv[argv.index("--entrypoint") + 1] == "python"
    assert argv[-3:] == ["-c", ui_assets.HASH_SCRIPT, ui_assets.SITE_MOUNT]
    assert "vol:/agimaestro-site:ro" in argv


def test_the_asset_schema_is_validated_fail_closed() -> None:
    base = {"name": "x", "version": "1", "url": "https://example.invalid/a", "sha256": "a" * 64}
    cases = [
        {**base, "kind": "tarball"},
        {**base, "kind": "file"},
        {**base, "kind": "file", "member": "/abs", "member_sha256": "b" * 64},
        {**base, "kind": "file", "member": "../x", "member_sha256": "b" * 64},
        {**base, "kind": "file", "member": "a/b", "member_sha256": "nothex"},
        {**base, "kind": "file", "member": "a/b", "member_sha256": "b" * 64, "platform": "linux/amd64"},
        {**base, "kind": "wheel"},
        {**base, "kind": "wheel", "platform": "linux/386"},
        {**base, "kind": "wheel", "platform": "linux/amd64", "member": "a/b"},
        {**base, "url": "http://example.invalid/a"},
    ]
    for entry in cases:
        with pytest.raises(tool_runner.ToolConfigError):
            tool_runner._assets({"assets": [entry]}, "playwright")


def test_the_playwright_entry_is_pinned_by_digest_and_optional() -> None:
    spec = tool_runner.load_tools()["playwright"]

    assert spec.image.endswith(
        "@sha256:480ed4660a817474a498c4d4f8cd58871a6d4354e57aa048d8ed53c3f2cc17f6"
    )
    assert spec.version == "1.65.3"
    assert spec.serves == ()
    assert spec.optional is True and spec.container_only is True
    assert spec.approx_size_mb == 1050
    assert spec.source_url == "https://mcr.microsoft.com/en-us/artifact/mar/playwright/python"
    axe = ui_assets.axe_asset(spec)
    assert axe.member == "package/axe.min.js"
    assert axe.member_sha256 == "29348999450cdf2849a8e70b7912fc2da85a849da39c0d0d5394f51d4a9ed95c"
    assert [wheel.platform for wheel in ui_assets.wheel_assets(spec, "linux/amd64")] == [
        "linux/amd64",
        "linux/amd64",
    ]
    assert ui_assets.site_volume_name(spec) == "agimaestro-asset-playwright-py-1.65.3"


def test_the_platform_is_chosen_from_the_docker_server_architecture() -> None:
    assert ui_assets.platform_for_arch("amd64") == "linux/amd64"
    assert ui_assets.platform_for_arch("arm64") == "linux/arm64"
    with pytest.raises(ui_assets.UiAssetError, match="not one the browser's wheels"):
        ui_assets.platform_for_arch("386")


# --- the check --------------------------------------------------------------------------------------------------------

def _completed(args: list[str], returncode: int = 0, stdout: str = "", stderr: str = "") -> Any:
    return subprocess.CompletedProcess(args=list(args), returncode=returncode, stdout=stdout, stderr=stderr)


def _git(repo: Path, *args: str) -> str:
    return subprocess.run(
        ["git", "-C", str(repo), *args], capture_output=True, text=True, encoding="utf-8", check=True
    ).stdout.strip()


def _repo(tmp_path: Path) -> tuple[Path, str]:
    repo = tmp_path / "repo"
    repo.mkdir(parents=True, exist_ok=True)
    _git(repo, "init", "-q")
    _git(repo, "config", "user.email", "owner@example.invalid")
    _git(repo, "config", "user.name", "owner")
    _git(repo, "config", "commit.gpgsign", "false")
    (repo / "app.py").write_text("x = 1\n", encoding="utf-8")
    _git(repo, "add", "-A", "-f")
    _git(repo, "commit", "-q", "-m", "baseline")
    return repo, _git(repo, "rev-parse", "HEAD").strip()


def _context(**overrides: Any) -> dict[str, Any]:
    spec: dict[str, Any] = {
        "mode": "image",
        "image": "python:3.12-slim",
        "argv": ["python", "app.py"],
        "port": 8000,
        "environment": {},
        "readiness": {
            "path": "/",
            "interval_seconds": 2,
            "timeout_seconds": 5,
            "start_timeout_seconds": 120,
        },
        "caps": {"cpus": 4.0, "memory_mb": 4096},
    }
    spec.update(overrides.pop("spec", {}))
    context: dict[str, Any] = {
        "project_key": PROJECT,
        "mode": "image",
        "spec": spec,
        "compose_path": None,
        "compose_sha256": None,
        "image_ids": {"python:3.12-slim": IMAGE_ID},
        "approved_by": "owner",
        "approved_at": "2026-12-09 12:00:00",
    }
    context.update(overrides)
    return context


def _spec() -> tool_runner.ToolSpec:
    """A browser spec whose pins are the digests of the files the test writes, so verification is real."""
    wheel = _wheel({"playwright/__init__.py": (b"x = 1\n", 0o644)})
    return tool_runner.ToolSpec(
        name="playwright",
        version="1.65.3",
        image="mcr.microsoft.com/playwright/python:v1.65.3-noble@sha256:" + "f" * 64,
        binary="python",
        serves=(),
        applies_to="always",
        timeout_seconds=900,
        ok_exit_codes=(0,),
        optional=True,
        container_only=True,
        approx_size_mb=1050,
        source_url="https://mcr.microsoft.com/en-us/artifact/mar/playwright/python",
        assets=(
            tool_runner.ToolAsset(
                name="axe-core",
                version="4.14.1",
                url="https://registry.npmjs.org/axe-core/-/axe-core-4.14.1.tgz",
                sha256=hashlib.sha256(AXE_BYTES).hexdigest(),
                kind=tool_runner.ASSET_FILE,
                member="package/axe.min.js",
                member_sha256=hashlib.sha256(AXE_BYTES).hexdigest(),
            ),
            tool_runner.ToolAsset(
                name="playwright",
                version="1.65.3",
                url="https://files.pythonhosted.org/packages/x/playwright.whl",
                sha256=hashlib.sha256(wheel).hexdigest(),
                kind=tool_runner.ASSET_WHEEL,
                platform="linux/amd64",
            ),
        ),
    )


def _install_assets(
    home: Path, spec: tool_runner.ToolSpec, *, manifest: dict[str, str] | None = None
) -> None:
    """Write the pinned files into the cache, with the manifest the volume is verified against."""
    axe = ui_assets.axe_asset(spec)
    tool_runner.asset_path(home, axe).parent.mkdir(parents=True, exist_ok=True)
    tool_runner.asset_path(home, axe).write_bytes(AXE_BYTES)
    for wheel in ui_assets.wheel_assets(spec, "linux/amd64"):
        tool_runner.asset_path(home, wheel).parent.mkdir(parents=True, exist_ok=True)
        tool_runner.asset_path(home, wheel).write_bytes(
            _wheel({"playwright/__init__.py": (b"x = 1\n", 0o644)})
        )
    ui_assets.save_manifest(home, spec, manifest if manifest is not None else dict(SITE_MANIFEST))


class FakeDocker:
    """A scripted Docker CLI for the check: the sandbox's calls, the volume's and the browser's."""

    def __init__(
        self,
        *,
        image_ids: dict[str, str] | None = None,
        arch: str = "amd64",
        volume_present: bool = True,
        volume_hashes: dict[str, str] | None = None,
        populate_failure: str | None = None,
        verify_failure: str | None = None,
        logs: str = "",
        browser_image_missing: bool = False,
    ) -> None:
        self.image_ids = dict(image_ids or {"python:3.12-slim": IMAGE_ID})
        self.browser_image_missing = browser_image_missing
        self.arch = arch
        self.volume_present = volume_present
        # The volume verification is answered with the manifest's own hashes unless the test says otherwise: a fake
        # that answered nothing would make every check unavailable before the browser ran.
        self.volume_hashes = dict(SITE_MANIFEST if volume_hashes is None else volume_hashes)
        self.populate_failure = populate_failure
        self.verify_failure = verify_failure
        self.logs = logs
        self.calls: list[list[str]] = []
        self.timeouts: list[float] = []

    def __call__(self, args: list[str], timeout: float) -> Any:
        self.calls.append(list(args))
        self.timeouts.append(float(timeout))
        return self._answer(list(args))

    def runs(self) -> list[list[str]]:
        return [call for call in self.calls if call[:1] == ["run"]]

    def browser_runs(self) -> list[list[str]]:
        return [call for call in self.runs() if ui_assets.RUNNER_NAME in call]

    def _answer(self, args: list[str]) -> Any:
        if args[:1] == ["version"]:
            return _completed(args, 0, stdout=self.arch + "\n")
        if args[:2] == ["image", "inspect"]:
            fmt = args[args.index("--format") + 1]
            reference = args[-1]
            if fmt == "{{.Id}}":
                if reference not in self.image_ids:
                    return _completed(args, 1, stderr=f"Error: No such image: {reference}")
                return _completed(args, 0, stdout=self.image_ids[reference] + "\n")
            return _completed(args, 0, stdout="\n")
        if args[:2] == ["volume", "inspect"]:
            if not self.volume_present:
                return _completed(args, 1, stderr="Error: No such volume")
            return _completed(args, 0, stdout=args[-1] + "\n")
        if args[:2] == ["volume", "create"]:
            return _completed(args, 0, stdout=args[-1] + "\n")
        if args[:2] == ["network", "create"]:
            return _completed(args, 0, stdout="network-id\n")
        if args[:2] == ["network", "ls"]:
            return _completed(args, 0, stdout="")
        if args[:2] == ["volume", "ls"]:
            return _completed(args, 0, stdout="")
        if args[:2] == ["ps", "-a"]:
            return _completed(args, 0, stdout="")
        if args[:1] == ["rm"] or args[:2] in (["network", "rm"], ["volume", "rm"]):
            return _completed(args, 0, stdout="")
        if args[:1] == ["inspect"]:
            return _completed(
                args, 0, stdout=json.dumps({"Running": True, "Status": "running", "ExitCode": 0})
            )
        if args[:1] == ["logs"]:
            return _completed(args, 0, stdout=self.logs)
        if args[:1] == ["run"]:
            if "--entrypoint" in args:
                entrypoint = args[args.index("--entrypoint") + 1]
                if entrypoint == "sh":
                    if self.populate_failure is not None:
                        return _completed(args, 1, stderr=self.populate_failure)
                    return _completed(args, 0)
                if entrypoint == "python" and "-c" in args:
                    if self.verify_failure is not None:
                        return _completed(args, 1, stderr=self.verify_failure)
                    return _completed(args, 0, stdout=json.dumps(self.volume_hashes))
                if entrypoint == "curl":
                    return _completed(args, 0, stdout="200")
            return _completed(args, 0, stdout="container-id\n")
        return _completed(args, 1, stderr=f"unexpected call: {args}")


class FakeBounded:
    """The bounded reader: records the browser argv and answers the runner's document.

    ``inspect`` runs at call time, while the per-run directory still exists: the sandbox's teardown removes it with
    the snapshot, so a test that wants to see what the browser was given has to look before the run returns.
    """

    def __init__(
        self,
        document: dict[str, Any] | None = None,
        *,
        returncode: int = 0,
        stderr: str = "",
        inspect: Any = None,
    ) -> None:
        self.document = document if document is not None else {"pages": ["/"], "hits": []}
        self.returncode = returncode
        self.stderr = stderr
        self.inspect = inspect
        self.seen: Any = None
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str], timeout: float) -> Any:
        self.calls.append(list(args))
        if self.inspect is not None:
            self.seen = self.inspect()
        return _completed(args, self.returncode, stdout=json.dumps(self.document), stderr=self.stderr)


def _db(tmp_path: Path, repo: Path | None = None) -> Path:
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id) "
            "VALUES(?, ?, ?, '')",
            (PROJECT, PROJECT.upper(), str(repo) if repo is not None else ""),
        )
        conn.commit()
    return db


def _run_row(db: Path, *, run_id: str = RUN_ID, scope: str = "full") -> None:
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash, profile, scope)
               VALUES(?, ?, 'COMPLETED', ?, 'tree', 'pre-release', ?)""",
            (run_id, PROJECT, COMMIT, scope),
        )
        conn.commit()


def _patch_spec(
    monkeypatch: pytest.MonkeyPatch, spec: tool_runner.ToolSpec, real: dict[str, Any]
) -> None:
    """The browser spec the test pins, and the real readiness probe the sandbox needs to start."""
    monkeypatch.setattr(tool_runner, "load_tools", lambda: {**real, "playwright": spec})


def _check(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    *,
    root: Path | None = None,
    docker: FakeDocker | None = None,
    bounded: FakeBounded | None = None,
    spec: tool_runner.ToolSpec | None = None,
    home: Path | None = None,
    install: bool = True,
    **overrides: Any,
) -> dict[str, Any]:
    root = root if root is not None else tmp_path
    repo, commit = _repo(root)
    db = _db(root, repo)
    _run_row(db)
    home_path = home if home is not None else root / "home"
    spec = spec if spec is not None else _spec()
    real = tool_runner.load_tools()
    _patch_spec(monkeypatch, spec, real)
    if install:
        _install_assets(home_path, spec)
    docker = docker if docker is not None else FakeDocker()
    # The sandbox's readiness probe runs from its own pinned image, and the browser from the test's, so the fake
    # Docker must know both.
    docker.image_ids.setdefault(real["http-probe"].image, "sha256:" + "c" * 64)
    if not docker.browser_image_missing:
        docker.image_ids.setdefault(spec.image, IMAGE_ID)
    bounded = bounded if bounded is not None else FakeBounded()
    from agi_maestro import ci_check

    runtime = ci_check.DockerRuntime(command=["docker"], translate_paths=False, server_version="29.0")
    kwargs: dict[str, Any] = {
        "project_key": PROJECT,
        "context": _context(),
        "repo_path": repo,
        "commit": commit,
        "owner": {"pid": 4242, "process_start": 1},
        "home": home_path,
        "run_id": RUN_ID,
        "runner": docker,
        "runtime": runtime,
        "bounded": bounded,
        "config": {},
        "flows": [],
    }
    kwargs.update(overrides)
    return ui_check.run_ui_check(db, **kwargs)


def test_the_browser_argv_carries_the_hardening_and_never_privileged(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker = FakeDocker()
    bounded = FakeBounded()

    _check(tmp_path, monkeypatch, docker=docker, bounded=bounded)

    argv = bounded.calls[0]
    assert argv[:3] == ["run", "--rm", "--pull"]
    assert argv[argv.index("--pull") + 1] == "never"
    assert "--cap-drop=ALL" in argv
    assert argv[argv.index("--security-opt") + 1] == "no-new-privileges:true"
    assert "--read-only" in argv
    assert "--privileged" not in argv
    assert not any("seccomp" in token for token in argv)
    assert not any("unconfined" in token for token in argv)
    assert argv[argv.index("--pids-limit") + 1] == ui_check.BROWSER_PIDS_LIMIT
    assert argv[argv.index("--user") + 1] == "pwuser"
    assert argv[argv.index("--shm-size") + 1] == "256m"
    assert argv[argv.index("--tmpfs") + 1] == ui_check.BROWSER_TMPFS
    assert "noexec" not in " ".join(argv)
    assert argv[argv.index("-e") + 1] == "HOME=/tmp"
    assert "PYTHONPATH=/agimaestro-site" in argv
    assert argv[argv.index("--entrypoint") + 1] == "python"
    assert argv[-2] == "/agimaestro/ui_runner.py"
    # The browser reaches the app by the sandbox's target alias, never by the service's own name (found live).
    assert json.loads(argv[-1])["base_url"] == "http://agimaestro-target:8000"


def test_the_browser_argv_mounts_the_volume_and_the_runner_read_only(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bounded = FakeBounded()

    _check(tmp_path, monkeypatch, bounded=bounded)

    argv = bounded.calls[0]
    mounts = [argv[index + 1] for index, token in enumerate(argv) if token == "--mount"]
    assert mounts == [
        "type=volume,src=agimaestro-asset-playwright-py-1.65.3,dst=/agimaestro-site,readonly"
    ]
    volumes = [argv[index + 1] for index, token in enumerate(argv) if token == "-v"]
    assert len(volumes) == 1
    assert volumes[0].endswith(":/agimaestro:ro")
    # The image is the pinned ID, never a tag.
    assert argv[argv.index("--entrypoint") + 2] == IMAGE_ID


def test_the_per_run_directory_holds_only_the_runner_and_the_axe_file(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    def listing() -> dict[str, bytes]:
        root = tmp_path / "home" / "runtime-contexts"
        (context_dir,) = [entry for entry in root.iterdir() if entry.is_dir()]
        directory = context_dir / "agimaestro"
        return {entry.name: entry.read_bytes() for entry in directory.iterdir()}

    bounded = FakeBounded(inspect=listing)

    document = _check(tmp_path, monkeypatch, bounded=bounded)

    assert sorted(bounded.seen) == ["axe.min.js", "ui_runner.py"]
    assert bounded.seen["axe.min.js"] == AXE_BYTES
    assert bounded.seen["ui_runner.py"] == ui_assets.runner_source()
    # The teardown takes the whole context directory with it.
    assert not (tmp_path / "home" / "runtime-contexts" / str(document["context_id"])).exists()


def test_a_missing_image_is_unavailable_before_any_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker = FakeDocker(browser_image_missing=True)
    bounded = FakeBounded()

    document = _check(tmp_path, monkeypatch, docker=docker, bounded=bounded)

    assert document["status"] == ui_check.STATUS_UNAVAILABLE
    assert "tools pull --tool playwright" in document["reason"]
    assert docker.runs() == []
    assert bounded.calls == []


def test_a_missing_asset_is_unavailable_before_any_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec = _spec()
    home = tmp_path / "home"
    _install_assets(home, spec)
    tool_runner.asset_path(home, ui_assets.axe_asset(spec)).unlink()
    docker = FakeDocker()
    bounded = FakeBounded()

    document = _check(
        tmp_path, monkeypatch, docker=docker, bounded=bounded, spec=spec, home=home, install=False
    )

    assert document["status"] == ui_check.STATUS_UNAVAILABLE
    assert "axe-core" in document["reason"] and "tools pull" in document["reason"]
    assert docker.runs() == []


def test_a_mismatched_asset_is_unavailable_before_any_run(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec = _spec()
    home = tmp_path / "home"
    _install_assets(home, spec)
    tool_runner.asset_path(home, ui_assets.axe_asset(spec)).write_bytes(b"tampered")
    docker = FakeDocker()
    bounded = FakeBounded()

    document = _check(
        tmp_path, monkeypatch, docker=docker, bounded=bounded, spec=spec, home=home, install=False
    )

    assert document["status"] == ui_check.STATUS_UNAVAILABLE
    assert "does not match its SHA-256" in document["reason"]
    assert docker.runs() == []


def test_a_missing_volume_is_unavailable_before_the_browser_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker = FakeDocker(volume_present=False)
    bounded = FakeBounded()

    document = _check(tmp_path, monkeypatch, docker=docker, bounded=bounded)

    assert document["status"] == ui_check.STATUS_UNAVAILABLE
    assert "site volume" in document["reason"]
    assert bounded.calls == []


def test_a_manifest_mismatch_is_unavailable_before_the_browser_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker = FakeDocker(volume_hashes={"playwright/__init__.py": "b" * 64})
    bounded = FakeBounded()

    document = _check(tmp_path, monkeypatch, docker=docker, bounded=bounded)

    assert document["status"] == ui_check.STATUS_UNAVAILABLE
    assert "does not match its manifest" in document["reason"]
    assert bounded.calls == []


def test_a_missing_manifest_is_unavailable_before_the_browser_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec = _spec()
    home = tmp_path / "home"
    _install_assets(home, spec)
    ui_assets.manifest_path(home, spec).unlink()
    bounded = FakeBounded()

    document = _check(
        tmp_path, monkeypatch, bounded=bounded, spec=spec, home=home, install=False
    )

    assert document["status"] == ui_check.STATUS_UNAVAILABLE
    assert "no manifest" in document["reason"]
    assert bounded.calls == []


def test_the_check_scrubs_every_message_and_keeps_only_the_template(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bounded = FakeBounded(
        {
            "pages": ["/"],
            "hits": [
                {
                    "kind": "console_error",
                    "where": "/",
                    "message": "Error: login failed for owner@example.invalid token=abc123",
                }
            ],
        }
    )

    document = _check(tmp_path, monkeypatch, bounded=bounded)

    message = document["hits"][0]["message"]
    assert "owner@example.invalid" not in message
    assert "abc123" not in message
    assert "<EMAIL>" in message


def test_the_check_stores_the_sandbox_log_signatures(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker = FakeDocker(logs="2026-12-10T10:00:00Z ERROR app.views: checkout failed for order 42\n")

    document = _check(tmp_path, monkeypatch, docker=docker)

    assert document["status"] == ui_check.STATUS_RAN
    assert document["log_signatures"] >= 1
    with connect(tmp_path / "database" / "agi-maestro.db") as conn:
        rows = conn.execute(
            "SELECT * FROM sandbox_log_signatures WHERE run_id=?", (RUN_ID,)
        ).fetchall()
    assert rows and all(row["run_id"] == RUN_ID for row in rows)


def test_screenshots_are_written_only_with_the_setting(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    png = base64.b64encode(b"\x89PNG\r\n\x1a\n" + b"x" * 8).decode("ascii")
    bounded = FakeBounded(
        {"pages": ["/"], "hits": [], "screenshots": [{"where": "/", "png_base64": png}]}
    )

    off = _check(tmp_path, monkeypatch, bounded=bounded, root=tmp_path / "off")
    assert off["screenshots"] == {}
    assert not ui_check.screenshots_dir(tmp_path / "off" / "home", RUN_ID).exists()

    on = _check(
        tmp_path, monkeypatch, bounded=bounded, root=tmp_path / "on", keep_screenshots=True
    )
    assert on["screenshots"] == {"/": "screenshots/page.png"}
    assert (ui_check.screenshots_dir(tmp_path / "on" / "home", RUN_ID) / "page.png").is_file()


def test_the_ui_settings_refuse_an_unknown_key() -> None:
    with pytest.raises(ui_check.UiCheckError, match="unknown key"):
        ui_check.ui_settings({"ui": {"keep_screenshot": True}})
    with pytest.raises(ui_check.UiCheckError, match="true or false"):
        ui_check.ui_settings({"ui": {"keep_screenshots": "yes"}})
    assert ui_check.ui_settings({"ui": {"keep_screenshots": True}}) == {"keep_screenshots": True}


def test_a_runner_that_fails_is_unavailable_with_its_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bounded = FakeBounded(returncode=2, stderr="the playwright package is not importable")

    document = _check(tmp_path, monkeypatch, bounded=bounded)

    assert document["status"] == ui_check.STATUS_UNAVAILABLE
    assert "exited 2" in document["reason"]


def test_the_check_tears_the_sandbox_down(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker = FakeDocker()

    document = _check(tmp_path, monkeypatch, docker=docker)

    assert document["teardown"]["context_id"] == document["context_id"]
    assert not (tmp_path / "home" / "runtime-contexts" / str(document["context_id"])).exists()


def test_an_unavailable_document_carries_the_teardown_key() -> None:
    document = ui_check.unavailable("the browser image is not present")

    # A reader never has to test for the key: a check that did not run says so with the same shape.
    assert document["teardown"] is None
    assert document["flows"] == []
    assert document["status"] == ui_check.STATUS_UNAVAILABLE


def test_the_document_names_the_flows_the_run_declared(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bounded = FakeBounded({"pages": ["/"], "hits": []})
    flows = [{"name": "sign-in", "start": "/login", "steps": [{"expect_status": 200}], "timeout": 30}]

    document = _check(tmp_path, monkeypatch, bounded=bounded, flows=flows)

    assert document["status"] == ui_check.STATUS_RAN
    assert document["flows"] == ["sign-in"]
    assert json.loads(bounded.calls[0][-1])["flows"][0]["name"] == "sign-in"


def test_the_job_bounds_the_run_to_the_listed_pages() -> None:
    job = ui_check.job_document(_context(), [], screenshots=False, pages=["/checkout", "/cart"])

    assert job["pages"] == ["/checkout", "/cart"]
    # A job with pages never crawls: the depth is 0 whatever the crawl's default is.
    assert job["depth"] == 0
    assert job["crawl"] is False
    assert "pages" not in ui_check.job_document(_context(), [], screenshots=False)


def test_the_job_document_turns_the_crawl_off_for_a_flows_only_run() -> None:
    job = ui_check.job_document(_context(), [], screenshots=False, crawl=False)

    # An empty page list is "no page", never "crawl": the runner visits nothing and runs only the flows.
    assert job["pages"] == []
    assert job["depth"] == 0
    assert job["crawl"] is False
    # A job that does not turn the crawl off keeps the crawl's own bounds.
    assert "crawl" not in ui_check.job_document(_context(), [], screenshots=False)


def test_the_check_passes_the_listed_pages_to_the_runner(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bounded = FakeBounded({"pages": ["/checkout"], "hits": []})

    document = _check(tmp_path, monkeypatch, bounded=bounded, pages=["/checkout"])

    assert document["status"] == ui_check.STATUS_RAN
    job = json.loads(bounded.calls[0][-1])
    assert job["pages"] == ["/checkout"]
    assert job["depth"] == 0


def test_the_check_carries_each_listed_page_s_status(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    bounded = FakeBounded(
        {"pages": ["/checkout"], "page_statuses": {"/checkout": 404}, "hits": []}
    )

    document = _check(tmp_path, monkeypatch, bounded=bounded, pages=["/checkout"])

    assert document["status"] == ui_check.STATUS_RAN
    assert document["page_statuses"] == {"/checkout": 404}


def test_an_unavailable_document_carries_no_page_status() -> None:
    document = ui_check.unavailable("the browser image is not present")

    assert document["page_statuses"] == {}


def test_a_recheck_run_stores_no_log_signature(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    docker = FakeDocker(logs="2026-12-10T10:00:00Z ERROR app.views: checkout failed for order 42\n")

    document = _check(tmp_path, monkeypatch, docker=docker, store_signatures=False)

    assert document["status"] == ui_check.STATUS_RAN
    assert document["log_signatures"] >= 1
    with connect(tmp_path / "database" / "agi-maestro.db") as conn:
        rows = conn.execute("SELECT * FROM sandbox_log_signatures").fetchall()
    assert rows == []


class _CapsSandbox:
    """The three attributes `_browser_caps` reads: the stored spec, the started containers and the reserved slots."""

    def __init__(self, containers: int, *, extra: int = 1) -> None:
        self.spec = {"caps": {"cpus": 4.0, "memory_mb": 4096}}
        self.extra_containers = extra
        self._containers = [f"c{index}" for index in range(containers)]

    def document(self) -> dict[str, Any]:
        return {"containers": list(self._containers)}


def test_the_browser_takes_the_reserved_slot_not_the_probe_share(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    def shares(cpus: float, memory: int, count: int) -> list[tuple[float, int]]:
        return [(float(index + 1), (index + 1) * 100) for index in range(count)]

    monkeypatch.setattr(ui_check, "divide_caps", shares)

    # One started container, the browser's slot and the probe: the browser is the second share, never the last.
    assert ui_check._browser_caps(_CapsSandbox(1)) == (2.0, 200)
    assert ui_check._browser_caps(_CapsSandbox(2)) == (3.0, 300)


def test_a_sandbox_without_a_reserved_slot_cannot_place_the_browser() -> None:
    with pytest.raises(ui_check.UiCheckError, match="reserved no slot"):
        ui_check._browser_caps(_CapsSandbox(1, extra=0))


# --- the findings -----------------------------------------------------------------------------------------------------

def _document(*hits: dict[str, Any], **overrides: Any) -> dict[str, Any]:
    document: dict[str, Any] = {
        "check_id": ui_findings.CHECK_ID,
        "status": ui_check.STATUS_RAN,
        "reason": "",
        "pages": ["/"],
        "hits": list(hits),
        "screenshots": {},
        "context_id": "abc123abc123",
        "log_signatures": 0,
    }
    document.update(overrides)
    return document


def test_the_summary_counts_each_kind_and_names_the_pages_and_flows() -> None:
    document = _document(
        {"kind": "http_5xx", "where": "/a", "route": "/x", "status": 500},
        {"kind": "console_error", "where": "/a", "message": "CANARY-9f3a2b"},
        {"kind": "console_error", "where": "/b", "message": "bang"},
        pages=["/a", "/b"],
        flows=["sign-in"],
        log_signatures=3,
    )

    summary = ui_check.check_summary(document)

    assert summary["kinds"] == {"console_error": 2, "http_5xx": 1}
    assert summary["hits"] == 3
    assert summary["pages"] == ["/a", "/b"]
    assert summary["flows"] == ["sign-in"]
    assert summary["status"] == ui_check.STATUS_RAN
    assert summary["log_signatures"] == 3
    # The summary names how many of each kind there were, never a hit's message.
    assert "CANARY-9f3a2b" not in json.dumps(summary)


def _store_document(db: Path, document: dict[str, Any], *, run_id: str = RUN_ID) -> None:
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO program_check_runs(run_id, check_id, status, reason, details_json)
               VALUES(?,?,?,?,?)
               ON CONFLICT(run_id, check_id) DO UPDATE SET
                   status=excluded.status, reason=excluded.reason, details_json=excluded.details_json""",
            (
                run_id,
                ui_findings.CHECK_ID,
                str(document.get("status") or ""),
                document.get("reason"),
                json.dumps(document, sort_keys=True),
            ),
        )
        conn.commit()


def _upsert(db: Path, *, run_id: str = RUN_ID, document: dict[str, Any] | None = None) -> list[str]:
    with connect(db) as conn:
        ids = ui_findings.upsert_ui_findings(
            conn,
            project_key=PROJECT,
            audit_run_id=run_id,
            verification_run_id=f"VRUN-{run_id}",
            snapshot_id="SNAP-1",
            base_commit_sha=COMMIT,
            document=document,
        )
        conn.commit()
    return ids


def _findings(db: Path) -> list[dict[str, Any]]:
    with connect(db) as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM findings ORDER BY finding_id").fetchall()]


def test_one_finding_per_signature_and_selector_deduplicated_across_pages(
    tmp_path: Path,
) -> None:
    db = _db(tmp_path)
    _run_row(db)
    document = _document(
        {"kind": "http_5xx", "where": "/a", "route": "/checkout", "status": 500},
        {"kind": "http_5xx", "where": "/b", "route": "/checkout", "status": 500},
        {"kind": "a11y", "where": "/a", "rule": "button-name", "impact": "critical", "selector": "#go"},
        {"kind": "a11y", "where": "/b", "rule": "button-name", "impact": "critical", "selector": "#go"},
    )

    ids = _upsert(db, document=document)

    assert len(ids) == 2
    rows = _findings(db)
    five = next(row for row in rows if row["subcategory"] == "http_5xx")
    evidence = json.loads(five["ui_evidence_json"])
    assert evidence["pages"] == ["/a", "/b"]
    assert evidence["signature"] == "500 /checkout"
    assert evidence["selector"] == ""


def test_the_fingerprint_is_the_check_the_signature_and_the_selector() -> None:
    first = ui_findings.ui_fingerprint(PROJECT, "button-name", "#go")
    second = ui_findings.ui_fingerprint(PROJECT, "button-name", "#stop")

    assert first != second
    assert len(first) == 32
    assert first == ui_findings.ui_fingerprint(PROJECT, "button-name", "#go")


def test_the_severities_follow_the_adr_table() -> None:
    assert ui_findings.severity_of({"kind": "http_5xx", "status": 500}) == "HIGH"
    assert ui_findings.severity_of({"kind": "page_error"}) == "HIGH"
    assert ui_findings.severity_of({"kind": "a11y", "impact": "critical"}) == "HIGH"
    assert ui_findings.severity_of({"kind": "console_error"}) == "MEDIUM"
    assert ui_findings.severity_of({"kind": "a11y", "impact": "serious"}) == "MEDIUM"
    assert ui_findings.severity_of({"kind": "flow_status", "status": 500}) == "MEDIUM"
    assert ui_findings.severity_of({"kind": "flow_failed"}) == "MEDIUM"


def test_a_page_error_upgrades_a_console_error_of_the_same_message(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _run_row(db)
    document = _document(
        {"kind": "console_error", "where": "/cart", "message": "TypeError: cart is empty"},
        {"kind": "page_error", "where": "/cart", "message": "TypeError: cart is empty"},
    )

    ids = _upsert(db, document=document)

    # A page error and a console error of one text share the signature: one finding, at the worse severity.
    rows = _findings(db)
    assert len(ids) == 1
    assert len(rows) == 1
    assert rows[0]["severity"] == "HIGH"
    assert rows[0]["subcategory"] == "page_error"


def test_the_finding_text_holds_no_page_or_console_text(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _run_row(db)
    canary = "CANARY-9f3a2b"
    document = _document(
        {"kind": "console_error", "where": "/cart", "message": f"Error: {canary} failed"},
        {"kind": "page_error", "where": "/cart", "message": f"TypeError: {canary}"},
    )

    _upsert(db, document=document)

    rows = _findings(db)
    assert len(rows) == 2
    for row in rows:
        for column in (
            "title",
            "evidence",
            "impact",
            "recommendation",
            "acceptance_criteria",
            "remediation_review",
            "technical_rationale",
        ):
            assert canary not in str(row[column] or "")
    # The scrubbed template is the signature, and it lives in the evidence JSON only.
    assert any(canary in str(row["ui_evidence_json"]) for row in rows)


def test_the_findings_are_built_from_the_run_s_stored_document(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _store_document(
        db, _document({"kind": "http_5xx", "where": "/a", "route": "/x", "status": 500})
    )

    ids = _upsert(db)

    assert len(ids) == 1
    assert json.loads(_findings(db)[0]["ui_evidence_json"])["signature"] == "500 /x"


def test_a_later_run_updates_the_finding(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document({"kind": "http_5xx", "where": "/a", "route": "/x", "status": 500}))
    first = _findings(db)[0]
    _run_row(db, run_id="RUN-2")
    _upsert(
        db,
        run_id="RUN-2",
        document=_document(
            {"kind": "http_5xx", "where": "/a", "route": "/x", "status": 500},
            {"kind": "http_5xx", "where": "/b", "route": "/x", "status": 500},
        ),
    )

    rows = _findings(db)

    assert len(rows) == 1
    assert rows[0]["finding_id"] == first["finding_id"]
    assert rows[0]["last_seen_run_id"] == "RUN-2"
    assert json.loads(rows[0]["ui_evidence_json"])["pages"] == ["/a", "/b"]


def test_a_full_run_resolves_a_gone_hit(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document({"kind": "console_error", "where": "/a", "message": "boom"}))
    _run_row(db, run_id="RUN-2")

    _upsert(db, run_id="RUN-2", document=_document())

    rows = _findings(db)
    assert [row["lifecycle"] for row in rows] == ["RESOLVED"]


def test_a_diff_scope_run_never_resolves_a_gone_hit(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document({"kind": "console_error", "where": "/a", "message": "boom"}))
    _run_row(db, run_id="RUN-2", scope="diff")

    _upsert(db, run_id="RUN-2", document=_document())

    assert [row["lifecycle"] for row in _findings(db)] == ["OPEN"]


def test_a_truncated_run_never_resolves_a_gone_hit(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document({"kind": "console_error", "where": "/a", "message": "boom"}))
    _run_row(db, run_id="RUN-2")

    _upsert(db, run_id="RUN-2", document=_document(truncated=True))

    # The hit cap dropped hits, so the run saw less than the whole application: an unseen hit is unknown, not gone.
    assert [row["lifecycle"] for row in _findings(db)] == ["OPEN"]


def test_a_page_capped_run_resolves_only_a_finding_whose_pages_it_visited(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document({"kind": "console_error", "where": "/a", "message": "boom"}))
    _run_row(db, run_id="RUN-2")

    _upsert(db, run_id="RUN-2", document=_document(pages=["/b"], page_capped=True))

    # The crawl stopped at its page cap before it reached `/a`, where the finding was seen: it stays OPEN.
    assert [row["lifecycle"] for row in _findings(db)] == ["OPEN"]

    _run_row(db, run_id="RUN-3")

    _upsert(db, run_id="RUN-3", document=_document(pages=["/a", "/b"], page_capped=True))

    # The capped crawl did visit every page the finding names: the hit is really gone.
    assert [row["lifecycle"] for row in _findings(db)] == ["RESOLVED"]


def test_an_unavailable_check_resolves_nothing(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document({"kind": "console_error", "where": "/a", "message": "boom"}))
    _run_row(db, run_id="RUN-2")

    ids = _upsert(
        db,
        run_id="RUN-2",
        document=ui_check.unavailable("the browser image is not present"),
    )

    assert ids == []
    assert [row["lifecycle"] for row in _findings(db)] == ["OPEN"]


def test_a_ui_finding_is_recorded_without_a_file_and_not_execution_eligible(
    tmp_path: Path,
) -> None:
    db = _db(tmp_path)
    _run_row(db)

    _upsert(
        db,
        document=_document(
            {"kind": "a11y", "where": "/", "rule": "image-alt", "impact": "critical", "selector": "img"}
        ),
    )

    row = _findings(db)[0]
    assert row["check_id"] == "UI-RUNTIME"
    assert row["category"] == "ui"
    assert row["evidence_class"] == "E1"
    assert row["severity"] == "HIGH"
    assert row["file_path"] is None
    assert row["execution_eligible"] == 0


def test_a_ui_finding_is_never_auto_approved(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document({"kind": "console_error", "where": "/", "message": "boom"}))
    row = _findings(db)[0]
    policy = {
        "enabled": True,
        "max_findings": 10,
        "severities": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        "categories_allow": [],
        "categories_deny": [],
        "checks_allow": [],
        "checks_deny": [],
        "evidence_classes": ["E1", "E2", "E3"],
        "paths_allow": [],
        "paths_deny": [],
        "max_changed_files": 5,
        "max_per_day": 10,
        "expires_at": None,
        "allow_single_model_verification": True,
        "require_family_independence": False,
    }

    violations = apply_policy.finding_violations(policy, row)

    assert apply_policy.UI_RUNTIME_NO_LOCATION_NEVER_AUTO_APPROVED in violations


# --- the verified file pointers ---------------------------------------------------------------------------------------

def _stamp(seconds: int = 0) -> str:
    """A UTC stamp in the format the pipeline writes, ``seconds`` after 2026-12-10 12:00:00."""
    moment = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=seconds)
    return moment.strftime("%Y-%m-%d %H:%M:%S")


def _at(seconds: int = 0) -> int:
    """The same moment in UTC epoch milliseconds, as the runner stamps a hit."""
    moment = datetime(2026, 12, 10, 12, 0, 0, tzinfo=timezone.utc) + timedelta(seconds=seconds)
    return int(moment.timestamp() * 1000)


def _signature(
    location: str | None, *, level: str = "ERROR", first: int = 0, last: int = 0
) -> ExtractedSignature:
    """One log signature of the sandbox's pipeline, mapped to ``location``."""
    return ExtractedSignature(
        signature_hash=f"h-{location}-{level}-{first}-{last}",
        template="boom",
        level=level,
        count=1,
        first_seen_at=_stamp(first),
        last_seen_at=_stamp(last),
        mapped_location=location,
    )


def _five_hundred(**overrides: Any) -> dict[str, Any]:
    hit: dict[str, Any] = {
        "kind": "http_5xx",
        "where": "/checkout",
        "route": "/checkout",
        "status": 500,
        "at": _at(0),
    }
    hit.update(overrides)
    return hit


def _pointer_hit(**overrides: Any) -> dict[str, Any]:
    """A 5xx hit the check gave a verified pointer."""
    hit = _five_hundred(
        file_path="app.py", line=1, location_source=ui_check.LOCATION_SOURCE
    )
    hit.update(overrides)
    return hit


def test_a_5xx_hit_in_the_window_gets_a_verified_pointer(tmp_path: Path) -> None:
    repo, commit = _repo(tmp_path)

    correlated = ui_check.correlate_hits(
        [_five_hundred(at=_at(1))],
        [_signature("app.py:1", first=0, last=1)],
        repo_path=repo,
        commit=commit,
    )

    assert correlated[0]["file_path"] == "app.py"
    assert correlated[0]["line"] == 1
    assert correlated[0]["location_source"] == ui_check.LOCATION_SOURCE


def test_a_page_error_in_the_window_gets_a_verified_pointer(tmp_path: Path) -> None:
    repo, commit = _repo(tmp_path)

    correlated = ui_check.correlate_hits(
        [{"kind": "page_error", "where": "/", "message": "boom", "at": _at(0)}],
        [_signature("app.py:1", first=-1, last=1)],
        repo_path=repo,
        commit=commit,
    )

    assert correlated[0]["file_path"] == "app.py"
    assert correlated[0]["line"] == 1


def test_a_hit_outside_the_window_gets_no_pointer(tmp_path: Path) -> None:
    repo, commit = _repo(tmp_path)

    correlated = ui_check.correlate_hits(
        [_five_hundred(at=_at(0))],
        [_signature("app.py:1", first=10, last=10)],
        repo_path=repo,
        commit=commit,
    )

    assert "file_path" not in correlated[0]
    assert "location_source" not in correlated[0]


def test_a_tie_between_two_signatures_gets_no_pointer(tmp_path: Path) -> None:
    repo, commit = _repo(tmp_path)
    (repo / "other.py").write_text("y = 2\n", encoding="utf-8")
    _git(repo, "add", "-A", "-f")
    _git(repo, "commit", "-q", "-m", "other")
    commit = _git(repo, "rev-parse", "HEAD")

    correlated = ui_check.correlate_hits(
        [_five_hundred(at=_at(0))],
        [_signature("app.py:1", first=-2, last=-2), _signature("other.py:1", first=2, last=2)],
        repo_path=repo,
        commit=commit,
    )

    # Both are two seconds away: the check never guesses between them.
    assert "file_path" not in correlated[0]


def test_the_closest_signature_wins(tmp_path: Path) -> None:
    repo, commit = _repo(tmp_path)
    (repo / "other.py").write_text("y = 2\n", encoding="utf-8")
    _git(repo, "add", "-A", "-f")
    _git(repo, "commit", "-q", "-m", "other")
    commit = _git(repo, "rev-parse", "HEAD")

    correlated = ui_check.correlate_hits(
        [_five_hundred(at=_at(0))],
        [_signature("app.py:1", first=-2, last=-2), _signature("other.py:1", first=1, last=1)],
        repo_path=repo,
        commit=commit,
    )

    assert correlated[0]["file_path"] == "other.py"


def test_a_warn_level_signature_gets_no_pointer(tmp_path: Path) -> None:
    repo, commit = _repo(tmp_path)

    correlated = ui_check.correlate_hits(
        [_five_hundred(at=_at(0))],
        [_signature("app.py:1", level="WARN", first=0, last=0)],
        repo_path=repo,
        commit=commit,
    )

    assert "file_path" not in correlated[0]


def test_a_path_outside_the_snapshot_gets_no_pointer(tmp_path: Path) -> None:
    repo, commit = _repo(tmp_path)

    for location in ("../outside.py:1", "/etc/passwd:1", "C:/Windows/win.ini:1"):
        correlated = ui_check.correlate_hits(
            [_five_hundred(at=_at(0))],
            [_signature(location, first=0, last=0)],
            repo_path=repo,
            commit=commit,
        )
        assert "file_path" not in correlated[0], location


def test_a_link_gets_no_pointer(tmp_path: Path) -> None:
    repo, commit = _repo(tmp_path)
    blob = subprocess.run(
        ["git", "-C", str(repo), "hash-object", "-w", "--stdin"],
        input="app.py",
        capture_output=True,
        text=True,
        check=True,
    ).stdout.strip()
    _git(repo, "update-index", "--add", "--cacheinfo", f"120000,{blob},link.py")
    _git(repo, "commit", "-q", "-m", "link")
    commit = _git(repo, "rev-parse", "HEAD")

    correlated = ui_check.correlate_hits(
        [_five_hundred(at=_at(0))],
        [_signature("link.py:1", first=0, last=0)],
        repo_path=repo,
        commit=commit,
    )

    assert "file_path" not in correlated[0]


def test_a_secret_file_gets_no_pointer(tmp_path: Path) -> None:
    repo, commit = _repo(tmp_path)
    (repo / ".env").write_text("API_KEY=not-a-real-secret\n", encoding="utf-8")
    _git(repo, "add", "-A", "-f")
    _git(repo, "commit", "-q", "-m", "env")
    commit = _git(repo, "rev-parse", "HEAD")

    correlated = ui_check.correlate_hits(
        [_five_hundred(at=_at(0))],
        [_signature(".env:1", first=0, last=0)],
        repo_path=repo,
        commit=commit,
    )

    assert "file_path" not in correlated[0]


def test_a_line_past_the_end_gets_no_pointer(tmp_path: Path) -> None:
    repo, commit = _repo(tmp_path)

    correlated = ui_check.correlate_hits(
        [_five_hundred(at=_at(0))],
        [_signature("app.py:99", first=0, last=0)],
        repo_path=repo,
        commit=commit,
    )

    assert "file_path" not in correlated[0]


def test_a_console_error_never_gets_a_pointer(tmp_path: Path) -> None:
    repo, commit = _repo(tmp_path)

    correlated = ui_check.correlate_hits(
        [{"kind": "console_error", "where": "/", "message": "boom", "at": _at(0)}],
        [_signature("app.py:1", first=0, last=0)],
        repo_path=repo,
        commit=commit,
    )

    assert "file_path" not in correlated[0]


def test_the_location_split_is_public_and_splits_a_frame() -> None:
    from agi_maestro.runtime_context import sandbox as sandbox_module

    # The split lives in sandbox.py and is exported: ui_check imports it by its public name, never a private helper.
    assert "split_location" in sandbox_module.__all__
    assert sandbox_module.split_location("app/views.py:42") == ("app/views.py", 42)
    assert sandbox_module.split_location("app/views.py") == ("app/views.py", None)
    assert sandbox_module.split_location(None) == (None, None)


def test_a_finding_with_a_verified_pointer_is_located_and_execution_eligible(
    tmp_path: Path,
) -> None:
    db = _db(tmp_path)
    _run_row(db)

    _upsert(db, document=_document(_pointer_hit()))

    row = _findings(db)[0]
    assert row["file_path"] == "app.py"
    assert row["line_start"] == 1 and row["line_end"] == 1
    assert row["execution_eligible"] == 1
    evidence = json.loads(row["ui_evidence_json"])
    assert evidence["file_path"] == "app.py"
    assert evidence["line"] == 1
    assert evidence["location_source"] == ui_check.LOCATION_SOURCE
    assert "came from the application's log at the time of the failure" in row["evidence"]


def test_a_finding_without_a_pointer_stays_file_less_and_not_eligible(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _run_row(db)

    _upsert(db, document=_document(_five_hundred()))

    row = _findings(db)[0]
    assert row["file_path"] is None
    assert row["line_start"] is None and row["line_end"] is None
    assert row["execution_eligible"] == 0
    evidence = json.loads(row["ui_evidence_json"])
    assert evidence["file_path"] == ""
    assert evidence["line"] is None
    assert evidence["location_source"] == ""


def test_the_fingerprint_is_stable_when_a_pointer_appears(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document(_five_hundred()))
    first = _findings(db)[0]
    _run_row(db, run_id="RUN-2")

    _upsert(db, run_id="RUN-2", document=_document(_pointer_hit()))

    rows = _findings(db)
    assert len(rows) == 1
    assert rows[0]["finding_id"] == first["finding_id"]
    assert rows[0]["fingerprint"] == first["fingerprint"]
    assert rows[0]["file_path"] == "app.py"
    assert rows[0]["execution_eligible"] == 1


def _merge_target(
    db: Path,
    *,
    file_path: str | None = None,
    line: int | None = None,
    evidence: dict[str, Any] | None = None,
) -> str:
    """A finding of another check that a UI hit was merged into (ADR 0016 §4)."""
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO findings(
                   finding_id, project_key, run_id, fingerprint, title, category, check_id, evidence_class,
                   severity, confidence, file_path, line_start, line_end, evidence, impact, recommendation,
                   lifecycle, verification_status, execution_eligible, first_seen_run_id, last_seen_run_id,
                   ui_evidence_json
               ) VALUES('F-AGENT-1', ?, ?, 'fp-agent-1', 'an agent finding', 'security', 'AGENT', 'E2',
                   'HIGH', 'CONFIRMED', ?, ?, ?, 'evidence', 'impact', 'recommendation',
                   'OPEN', 'VERIFIED', 1, ?, ?, ?)""",
            (
                PROJECT,
                RUN_ID,
                file_path,
                line,
                line,
                RUN_ID,
                RUN_ID,
                json.dumps(evidence, sort_keys=True) if evidence is not None else None,
            ),
        )
        conn.commit()
    return "F-AGENT-1"


def _merge_ui_finding_into(db: Path, target_id: str) -> str:
    """Fold the UI finding into the target, as the merge pass does: the row is archived and points at the survivor."""
    with connect(db) as conn:
        row = conn.execute(
            "SELECT finding_id FROM findings WHERE check_id=? AND merged_into_finding_id IS NULL",
            (ui_findings.CHECK_ID,),
        ).fetchone()
        assert row is not None
        conn.execute(
            "UPDATE findings SET merged_into_finding_id=?, lifecycle='ARCHIVED' WHERE finding_id=?",
            (target_id, row["finding_id"]),
        )
        conn.commit()
    return str(row["finding_id"])


def _row_of(db: Path, finding_id: str) -> dict[str, Any]:
    return {item["finding_id"]: item for item in _findings(db)}[finding_id]


def test_a_merged_ui_hit_writes_its_verified_pointer_to_the_target(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document(_five_hundred()))
    target = _merge_target(db, file_path="other.py", line=5)
    _merge_ui_finding_into(db, target)

    _upsert(db, document=_document(_pointer_hit()))

    row = _row_of(db, target)
    # The repair scope reads the row's file_path: a located hit merged into another finding must name its own file.
    assert row["file_path"] == "app.py"
    assert row["line_start"] == 1 and row["line_end"] == 1
    assert row["execution_eligible"] == 1
    assert json.loads(row["ui_evidence_json"])["location_source"] == ui_check.LOCATION_SOURCE


def test_a_merged_ui_hit_without_a_pointer_never_leaves_eligibility_on_a_file_less_row(
    tmp_path: Path,
) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document(_pointer_hit()))
    target = _merge_target(db)
    _merge_ui_finding_into(db, target)

    _upsert(db, document=_document(_five_hundred()))

    row = _row_of(db, target)
    assert row["file_path"] is None
    assert row["execution_eligible"] == 0


def test_a_merged_ui_hit_without_a_pointer_is_not_eligible_on_an_unverified_file(
    tmp_path: Path,
) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document(_pointer_hit()))
    target = _merge_target(db, file_path="other.py", line=5)
    _merge_ui_finding_into(db, target)

    _upsert(db, document=_document(_five_hundred()))

    row = _row_of(db, target)
    # The target keeps its own file, but a file without a verified location is not fixable.
    assert row["file_path"] == "other.py"
    assert row["execution_eligible"] == 0


def test_a_merged_ui_hit_without_a_pointer_keeps_the_target_s_own_verified_location(
    tmp_path: Path,
) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document(_pointer_hit()))
    own = {
        "check_id": ui_findings.CHECK_ID,
        "kind": "http_5xx",
        "signature": "500 /old",
        "selector": "",
        "file_path": "app.py",
        "line": 1,
        "location_source": ui_check.LOCATION_SOURCE,
        "fingerprint": "fp-old",
    }
    target = _merge_target(db, file_path="app.py", line=1, evidence=own)
    _merge_ui_finding_into(db, target)

    _upsert(db, document=_document(_five_hundred()))

    row = _row_of(db, target)
    assert row["file_path"] == "app.py"
    assert row["line_start"] == 1
    assert row["execution_eligible"] == 1


def _permissive_policy() -> dict[str, Any]:
    return {
        "enabled": True,
        "max_findings": 10,
        "severities": ["LOW", "MEDIUM", "HIGH", "CRITICAL"],
        "categories_allow": [],
        "categories_deny": [],
        "checks_allow": [],
        "checks_deny": [],
        "evidence_classes": ["E1", "E2", "E3"],
        "paths_allow": [],
        "paths_deny": [],
        "max_changed_files": 5,
        "max_per_day": 10,
        "expires_at": None,
        "allow_single_model_verification": True,
        "require_family_independence": False,
    }


def test_a_ui_finding_with_a_verified_pointer_is_judged_by_the_policy(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document(_pointer_hit()))

    violations = apply_policy.finding_violations(_permissive_policy(), _findings(db)[0])

    assert violations == []


def test_a_ui_finding_with_a_file_but_no_verified_source_is_never_auto_approved(
    tmp_path: Path,
) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document(_five_hundred()))
    row = _findings(db)[0]
    # A row that cites a file without a verified source is still no verified location.
    row["file_path"] = "app.py"

    violations = apply_policy.finding_violations(_permissive_policy(), row)

    assert apply_policy.UI_RUNTIME_NO_LOCATION_NEVER_AUTO_APPROVED in violations


def test_a_ui_evidence_that_names_the_source_but_no_location_is_never_auto_approved(
    tmp_path: Path,
) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document(_five_hundred()))
    row = _findings(db)[0]
    # A hand-edited evidence: the source is there, the file and the line are not. The shared predicate requires all
    # three, so this is no verified location.
    row["ui_evidence_json"] = json.dumps(
        {
            "check_id": ui_findings.CHECK_ID,
            "location_source": ui_check.LOCATION_SOURCE,
            "file_path": "",
            "line": None,
        },
        sort_keys=True,
    )
    row["file_path"] = None
    row["line_start"] = None

    violations = apply_policy.finding_violations(_permissive_policy(), row)

    assert apply_policy.UI_RUNTIME_NO_LOCATION_NEVER_AUTO_APPROVED in violations


def test_the_apply_candidates_query_carries_the_ui_evidence(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document(_pointer_hit()))
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO decisions(finding_id, run_id, decision, superseded) VALUES(?, ?, 'APPLY', 0)",
            (_findings(db)[0]["finding_id"], RUN_ID),
        )
        conn.commit()

        candidates = apply_policy.apply_candidates(conn, PROJECT, RUN_ID)

    assert len(candidates) == 1
    assert json.loads(candidates[0]["ui_evidence_json"])["location_source"] == ui_check.LOCATION_SOURCE


def test_sarif_exports_a_ui_finding_as_repository_scoped(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document({"kind": "http_5xx", "where": "/a", "route": "/x", "status": 500}))

    document = sarif.build_sarif(db, RUN_ID)

    results = document["runs"][0]["results"]
    assert len(results) == 1
    assert results[0]["ruleId"] == "UI-RUNTIME"
    assert results[0]["properties"]["scope"] == sarif.REPOSITORY_SCOPE
    assert "locations" not in results[0]
    assert results[0]["properties"]["evidence_class"] == "E1"


def test_the_prompt_carries_no_ui_evidence_under_exposure_none(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document({"kind": "console_error", "where": "/cart", "message": "boom"}))

    prompt = ui_findings.prompt_with_ui_evidence("PROMPT", db, PROJECT, backend_local=True)

    assert prompt == "PROMPT"


def test_the_prompt_carries_the_evidence_under_exposure_all(tmp_path: Path) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document({"kind": "console_error", "where": "/cart", "message": "boom"}))
    with connect(db) as conn:
        conn.execute("UPDATE projects SET runtime_exposure='all' WHERE project_key=?", (PROJECT,))
        conn.commit()

    prompt = ui_findings.prompt_with_ui_evidence("PROMPT", db, PROJECT, backend_local=False)

    assert "UI-RUNTIME EVIDENCE" in prompt
    assert "/cart" in prompt
    assert "boom" in prompt


def test_the_prompt_carries_the_evidence_only_to_a_local_candidate_under_exposure_local(
    tmp_path: Path,
) -> None:
    db = _db(tmp_path)
    _run_row(db)
    _upsert(db, document=_document({"kind": "console_error", "where": "/cart", "message": "boom"}))
    with connect(db) as conn:
        conn.execute("UPDATE projects SET runtime_exposure='local' WHERE project_key=?", (PROJECT,))
        conn.commit()

    assert ui_findings.prompt_with_ui_evidence("PROMPT", db, PROJECT, backend_local=False) == "PROMPT"
    assert "UI-RUNTIME EVIDENCE" in ui_findings.prompt_with_ui_evidence(
        "PROMPT", db, PROJECT, backend_local=True
    )


# --- the catalog and the audit ----------------------------------------------------------------------------------------

def test_the_catalog_gives_ui_runtime_the_e1_evidence_class() -> None:
    check = audit_catalog.check_by_id("UI-RUNTIME")

    assert check["evidence"] == ["E1"]
    assert check["sources"] == ["program"]
    assert check["diff_scope"] is False


def test_only_pre_release_lists_ui_runtime_in_its_program_checks() -> None:
    assert "UI-RUNTIME" in resolve_profile("pre-release")["program_checks"]
    for name in ("quick-pr", "standard", "security-deep"):
        assert "UI-RUNTIME" not in resolve_profile(name)["program_checks"]


def test_a_checks_spec_adds_ui_runtime_like_perf_bench() -> None:
    resolved = apply_checks_spec(resolve_profile("standard"), "+UI-RUNTIME")

    assert resolved["program_checks"] == ["TEST-CI", "UI-RUNTIME"]
    assert "UI-RUNTIME" not in [
        check["id"] for one_pass in resolved["passes"] for check in one_pass["checks"]
    ]


def _patch_check(monkeypatch: pytest.MonkeyPatch, answer: Any) -> list[dict[str, Any]]:
    calls: list[dict[str, Any]] = []

    def fake(db_path: Any, **kwargs: Any) -> Any:
        calls.append({"db_path": db_path, **kwargs})
        if isinstance(answer, Exception):
            raise answer
        return answer

    monkeypatch.setattr(ui_check, "run_ui_check", fake)
    return calls


def _program_check(
    db: Path, check_id: str = "UI-RUNTIME", run_id: str = RUN_ID
) -> dict[str, Any] | None:
    with connect(db) as conn:
        row = conn.execute(
            "SELECT * FROM program_check_runs WHERE run_id=? AND check_id=?", (run_id, check_id)
        ).fetchone()
    return dict(row) if row is not None else None


def _cli_db(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, repo: Path) -> Path:
    db = _db(tmp_path, repo)
    _run_row(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path / "home")
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "events.jsonl")
    return db


def _stored_context(db: Path) -> None:
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO runtime_contexts(
                   project_key, mode, spec_json, compose_path, compose_sha256, image_ids_json,
                   approved_by, approved_at, updated_at
               ) VALUES(?, 'image', ?, NULL, NULL, ?, 'owner', '2026-12-09 12:00:00', '2026-12-09 12:00:00')""",
            (
                PROJECT,
                json.dumps(_context()["spec"], sort_keys=True),
                json.dumps({"python:3.12-slim": IMAGE_ID}, sort_keys=True),
            ),
        )
        conn.commit()


def test_the_audit_skips_ui_runtime_without_a_runtime_context(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, _ = _repo(tmp_path)
    db = _cli_db(tmp_path, monkeypatch, repo)
    calls = _patch_check(monkeypatch, _document())

    record = cli._run_ui_runtime(PROJECT, RUN_ID, repo, resolve_profile("pre-release"), None)

    assert record["status"] == cli.PROGRAM_CHECK_SKIPPED
    assert record["reason"] == cli.UI_RUNTIME_SKIP_NO_CONTEXT
    assert calls == []
    assert _program_check(db)["status"] == "SKIPPED"


def test_the_audit_records_an_unavailable_check_as_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, _ = _repo(tmp_path)
    db = _cli_db(tmp_path, monkeypatch, repo)
    _stored_context(db)
    _patch_check(monkeypatch, ui_check.unavailable("the browser image is not present"))

    record = cli._run_ui_runtime(PROJECT, RUN_ID, repo, resolve_profile("pre-release"), None)

    assert record["status"] == cli.PROGRAM_CHECK_SKIPPED
    assert record["reason"] == "the browser image is not present"
    assert _program_check(db)["status"] == "SKIPPED"


def test_the_audit_records_a_run_and_its_document(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, _ = _repo(tmp_path)
    db = _cli_db(tmp_path, monkeypatch, repo)
    _stored_context(db)
    _patch_check(
        monkeypatch,
        _document({"kind": "http_5xx", "where": "/a", "route": "/x", "status": 500}),
    )

    record = cli._run_ui_runtime(PROJECT, RUN_ID, repo, resolve_profile("pre-release"), None)

    assert record["status"] == cli.PROGRAM_CHECK_RAN
    row = _program_check(db)
    assert row["status"] == "RAN"
    details = json.loads(row["details_json"])
    assert details["pages"] == ["/"]
    assert details["hits"][0]["kind"] == "http_5xx"
    assert details["commit"] == COMMIT


def test_an_error_never_fails_the_audit(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    repo, _ = _repo(tmp_path)
    db = _cli_db(tmp_path, monkeypatch, repo)
    _stored_context(db)
    _patch_check(monkeypatch, RuntimeError("boom"))

    record = cli._run_ui_runtime(PROJECT, RUN_ID, repo, resolve_profile("pre-release"), None)

    assert record["status"] == cli.PROGRAM_CHECK_ERROR
    assert "boom" in record["reason"]
    assert _program_check(db)["status"] == "ERROR"


def test_a_profile_without_the_check_never_runs_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, _ = _repo(tmp_path)
    _cli_db(tmp_path, monkeypatch, repo)
    calls = _patch_check(monkeypatch, _document())

    assert cli._run_ui_runtime(PROJECT, RUN_ID, repo, resolve_profile("standard"), None) is None
    assert calls == []


def test_the_scope_says_why_the_check_was_skipped(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, _ = _repo(tmp_path)
    db = _cli_db(tmp_path, monkeypatch, repo)
    _patch_check(monkeypatch, _document())
    cli._run_ui_runtime(PROJECT, RUN_ID, repo, resolve_profile("pre-release"), None)

    text = review.generate_review_report(db, project_key=PROJECT, run_id=RUN_ID)

    assert "- **UI runtime:** `skipped` — no runtime context declared" in text


def test_the_scope_shows_what_the_browser_saw(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, _ = _repo(tmp_path)
    db = _cli_db(tmp_path, monkeypatch, repo)
    _stored_context(db)
    _patch_check(
        monkeypatch,
        _document(
            {"kind": "http_5xx", "where": "/a", "route": "/x", "status": 500},
            {"kind": "console_error", "where": "/a", "message": "boom"},
        ),
    )
    cli._run_ui_runtime(PROJECT, RUN_ID, repo, resolve_profile("pre-release"), None)

    text = review.generate_review_report(db, project_key=PROJECT, run_id=RUN_ID)

    assert "- **UI runtime:** `ran` — 1 page(s) crawled, 2 hit(s)" in text
    assert "console_error 1" in text and "http_5xx 1" in text


def test_the_ui_event_carries_a_summary_and_never_the_hits(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    repo, _ = _repo(tmp_path)
    db = _cli_db(tmp_path, monkeypatch, repo)
    _stored_context(db)
    _patch_check(
        monkeypatch,
        _document(
            {"kind": "http_5xx", "where": "/a", "route": "/x", "status": 500},
            {"kind": "console_error", "where": "/a", "message": "CANARY-9f3a2b"},
            pages=["/a"],
            flows=["sign-in"],
        ),
    )

    cli._run_ui_runtime(PROJECT, RUN_ID, repo, resolve_profile("pre-release"), None)

    with connect(db) as conn:
        row = conn.execute(
            "SELECT details FROM audit_events WHERE run_id=? AND event_type=?",
            (RUN_ID, cli.UI_RUNTIME_EVENT),
        ).fetchone()
    details = json.loads(row["details"])
    assert details["summary"]["kinds"] == {"console_error": 1, "http_5xx": 1}
    assert details["summary"]["hits"] == 2
    assert details["summary"]["pages"] == ["/a"]
    assert details["summary"]["flows"] == ["sign-in"]
    # The row keeps the document; the event keeps the summary, never a hit's message.
    assert "hits" not in details
    assert "CANARY-9f3a2b" not in row["details"]
    assert "CANARY-9f3a2b" in _program_check(db)["details_json"]


# --- the browser's holder and its site volume -------------------------------------------------------------------------

VOLUME = "agimaestro-asset-playwright-py-1.65.3"
HOLDER = "agimaestro-keep-playwright"


def _docker_runtime() -> Any:
    from agi_maestro import ci_check

    return ci_check.DockerRuntime(command=["docker"], translate_paths=False, server_version="29.0")


def _site_mount(volume: str = VOLUME, *, rw: bool = False) -> dict[str, Any]:
    """One mount entry of the site volume, as `container inspect --format {{json .Mounts}}` reports it."""
    return {
        "Type": "volume",
        "Name": volume,
        "Source": f"/var/lib/docker/volumes/{volume}/_data",
        "Destination": ui_assets.SITE_MOUNT,
        "Driver": "local",
        "Mode": "",
        "RW": rw,
        "Propagation": "",
    }


class FakeHolderDocker:
    """A scripted Docker CLI for the browser's holder: its image, its mounts and the calls that change them."""

    def __init__(
        self,
        *,
        image: str | None = None,
        mounts: list[dict[str, Any]] | None = None,
        create_failure: str | None = None,
        remove_failure: str | None = None,
    ) -> None:
        self.image = image
        self.mounts = list(mounts or [])
        self.create_failure = create_failure
        self.remove_failure = remove_failure
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str], timeout: float) -> Any:
        self.calls.append(list(args))
        if args[:2] == ["container", "inspect"]:
            if self.image is None:
                return _completed(args, 1, stderr=f"Error: No such container: {HOLDER}")
            if args[args.index("--format") + 1] == "{{.Config.Image}}":
                return _completed(args, 0, stdout=self.image + "\n")
            return _completed(args, 0, stdout=json.dumps(self.mounts))
        if args[:1] == ["rm"]:
            if self.remove_failure is not None:
                return _completed(args, 1, stderr=self.remove_failure)
            self.image = None
            self.mounts = []
            return _completed(args, 0, stdout=args[-1] + "\n")
        if args[:1] == ["create"]:
            if self.create_failure is not None:
                return _completed(args, 1, stderr=self.create_failure)
            self.image = args[-2]
            mount = args[args.index("--mount") + 1]
            self.mounts = [_site_mount(mount.split("src=", 1)[1].split(",", 1)[0])]
            return _completed(args, 0, stdout="holder-id\n")
        return _completed(args, 1, stderr=f"unexpected call: {args}")


def test_the_holder_is_created_with_the_site_volume_mounted_read_only() -> None:
    docker = FakeHolderDocker()

    status = ui_assets.ensure_holder(docker, _docker_runtime(), IMAGE_ID, VOLUME, HOLDER)

    assert status == "created"
    create = next(call for call in docker.calls if call[:1] == ["create"])
    assert create == [
        "create", "--name", HOLDER,
        "--label", "agimaestro.keep=true",
        "--label", f"agimaestro.asset={VOLUME}",
        "--network", "none",
        "--mount", f"type=volume,src={VOLUME},dst=/agimaestro-site,readonly",
        IMAGE_ID,
        "keep",
    ]


def test_a_holder_without_the_volume_is_removed_and_created_again() -> None:
    docker = FakeHolderDocker(image=IMAGE_ID, mounts=[])

    status = ui_assets.ensure_holder(docker, _docker_runtime(), IMAGE_ID, VOLUME, HOLDER)

    assert status == "replaced"
    assert [call for call in docker.calls if call[:1] == ["rm"]] == [["rm", HOLDER]]
    assert any(call[:1] == ["create"] for call in docker.calls)


def test_a_holder_from_another_image_is_removed_and_created_again() -> None:
    docker = FakeHolderDocker(image="sha256:" + "b" * 64, mounts=[_site_mount()])

    status = ui_assets.ensure_holder(docker, _docker_runtime(), IMAGE_ID, VOLUME, HOLDER)

    assert status == "replaced"
    assert [call for call in docker.calls if call[:1] == ["rm"]] == [["rm", HOLDER]]


def test_a_holder_that_mounts_the_volume_read_only_is_kept() -> None:
    docker = FakeHolderDocker(image=IMAGE_ID, mounts=[_site_mount()])

    status = ui_assets.ensure_holder(docker, _docker_runtime(), IMAGE_ID, VOLUME, HOLDER)

    assert status == "ok"
    assert [call for call in docker.calls if call[:1] in (["rm"], ["create"])] == []


def test_a_holder_that_mounts_the_volume_writable_is_replaced() -> None:
    docker = FakeHolderDocker(image=IMAGE_ID, mounts=[_site_mount(rw=True)])

    assert ui_assets.ensure_holder(docker, _docker_runtime(), IMAGE_ID, VOLUME, HOLDER) == "replaced"


def test_a_holder_that_cannot_be_inspected_is_never_duplicated() -> None:
    class _Broken(FakeHolderDocker):
        def __call__(self, args: list[str], timeout: float) -> Any:
            self.calls.append(list(args))
            return _completed(args, 1, stderr="Error: cannot connect to the Docker daemon")

    docker = _Broken()

    with pytest.raises(ui_assets.UiAssetError, match="cannot be inspected"):
        ui_assets.ensure_holder(docker, _docker_runtime(), IMAGE_ID, VOLUME, HOLDER)
    assert [call for call in docker.calls if call[:1] == ["create"]] == []


def test_the_pull_never_creates_a_volume_less_browser_holder(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: list[str] = []

    def fake_ensure_holder(runtime: Any, spec: Any) -> dict[str, Any]:
        created.append(spec.name)
        return {
            "tool": spec.name,
            "holder": f"agimaestro-keep-{spec.name}",
            "image": spec.image,
            "status": "created",
            "error": "",
        }

    monkeypatch.setattr(tool_runner, "ensure_holder", fake_ensure_holder)
    specs = tool_runner.load_tools()

    holders = cli._ensure_tool_holders(object(), [specs["gitleaks"], specs["playwright"]])

    # The browser's holder mounts the site volume, so the pull creates it with the volume, never here.
    assert created == ["gitleaks"]
    assert [item["tool"] for item in holders] == ["gitleaks"]


class FakeVolumeDocker:
    """A scripted Docker CLI for the site volumes: the labelled list and the ones a container still uses."""

    def __init__(
        self,
        volumes: list[str],
        *,
        in_use: tuple[str, ...] = (),
        list_failure: str | None = None,
    ) -> None:
        self.volumes = list(volumes)
        self.in_use = set(in_use)
        self.list_failure = list_failure
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str], timeout: float) -> Any:
        self.calls.append(list(args))
        if args[:2] == ["volume", "ls"]:
            if self.list_failure is not None:
                return _completed(args, 1, stderr=self.list_failure)
            return _completed(args, 0, stdout="\n".join(self.volumes) + "\n")
        if args[:2] == ["volume", "rm"]:
            name = args[-1]
            if name in self.in_use:
                return _completed(args, 1, stderr=f"Error: volume is in use - [{name}]")
            self.volumes = [one for one in self.volumes if one != name]
            return _completed(args, 0, stdout=name + "\n")
        return _completed(args, 1, stderr=f"unexpected call: {args}")


def test_the_pull_removes_the_older_site_volumes_and_reports_them() -> None:
    docker = FakeVolumeDocker(
        [VOLUME, "agimaestro-asset-playwright-py-1.64.0", "agimaestro-asset-playwright-py-1.63.0"],
        in_use=("agimaestro-asset-playwright-py-1.63.0",),
    )

    result = ui_assets.prune_older_site_volumes(docker, VOLUME)

    assert docker.calls[0] == [
        "volume", "ls",
        "--filter", "label=agimaestro.asset=playwright-py",
        "--format", "{{.Name}}",
    ]
    assert result["removed"] == ["agimaestro-asset-playwright-py-1.64.0"]
    # A volume a container still uses is reported as kept, never forced.
    assert result["kept"] == ["agimaestro-asset-playwright-py-1.63.0"]
    assert result["error"] == ""


def test_a_listing_that_fails_is_reported_and_never_raised() -> None:
    docker = FakeVolumeDocker([], list_failure="Error: cannot connect to the Docker daemon")

    result = ui_assets.prune_older_site_volumes(docker, VOLUME)

    assert result == {"removed": [], "kept": [], "error": "the browser's older site volumes cannot be listed"}


class FakeBrowserDocker:
    """A scripted Docker CLI for one browser pull: the arch, the image, the volume, the holder and the older volumes."""

    def __init__(self, *, volumes: list[str] | None = None, in_use: tuple[str, ...] = ()) -> None:
        self.volumes = list(volumes or [])
        self.in_use = set(in_use)
        self.holder_image: str | None = None
        self.holder_mounts: list[dict[str, Any]] = []
        self.calls: list[list[str]] = []

    def __call__(self, args: list[str], timeout: float) -> Any:
        self.calls.append(list(args))
        if args[:1] == ["version"]:
            return _completed(args, 0, stdout="amd64\n")
        if args[:2] == ["image", "inspect"]:
            return _completed(args, 0, stdout=IMAGE_ID + "\n")
        if args[:2] == ["volume", "create"]:
            return _completed(args, 0, stdout=args[-1] + "\n")
        if args[:2] == ["volume", "ls"]:
            return _completed(args, 0, stdout="\n".join(self.volumes) + "\n")
        if args[:2] == ["volume", "rm"]:
            name = args[-1]
            if name in self.in_use:
                return _completed(args, 1, stderr=f"Error: volume is in use - [{name}]")
            self.volumes = [one for one in self.volumes if one != name]
            return _completed(args, 0, stdout=name + "\n")
        if args[:2] == ["container", "inspect"]:
            if self.holder_image is None:
                return _completed(args, 1, stderr=f"Error: No such container: {HOLDER}")
            if args[args.index("--format") + 1] == "{{.Config.Image}}":
                return _completed(args, 0, stdout=self.holder_image + "\n")
            return _completed(args, 0, stdout=json.dumps(self.holder_mounts))
        if args[:1] == ["create"]:
            self.holder_image = args[-2]
            mount = args[args.index("--mount") + 1]
            self.holder_mounts = [_site_mount(mount.split("src=", 1)[1].split(",", 1)[0])]
            return _completed(args, 0, stdout="holder-id\n")
        if args[:1] == ["run"]:
            return _completed(args, 0)
        return _completed(args, 1, stderr=f"unexpected call: {args}")


def test_the_browser_pull_creates_the_holder_with_the_volume_and_removes_the_older_one(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    spec = _spec()
    home = tmp_path / "home"
    _install_assets(home, spec)
    docker = FakeBrowserDocker(volumes=["agimaestro-asset-playwright-py-1.64.0"])
    monkeypatch.setattr(cli, "_docker_runner", lambda runtime: docker)

    def fake_ensure_assets(
        spec: Any, home: Path, *, assets: Any = None, opener: Any = None
    ) -> list[dict[str, Any]]:
        return [
            {
                "tool": spec.name,
                "asset": asset.name,
                "version": asset.version,
                "kind": asset.kind,
                "platform": asset.platform,
                "status": "skipped",
                "error": "",
            }
            for asset in (assets if assets is not None else spec.assets)
        ]

    monkeypatch.setattr(tool_runner, "ensure_assets", fake_ensure_assets)

    records = cli._ensure_browser_assets(_docker_runtime(), spec, home=home)

    volume = next(record for record in records if record["asset"] == "site volume")
    assert volume["status"] == "populated"
    assert volume["holder"] == "created"
    assert volume["removed"] == ["agimaestro-asset-playwright-py-1.64.0"]
    assert volume["kept"] == []
    # The holder mounts the new volume, and the older one is gone.
    assert docker.holder_mounts[0]["Name"] == VOLUME
    assert docker.volumes == []


def _arch_runner(arch: str = "amd64") -> Any:
    """A Docker runner that answers the server's architecture, which is all the asset plan asks."""

    def run(args: list[str], timeout: float) -> Any:
        if args[:1] == ["version"]:
            return _completed(args, 0, stdout=arch + "\n")
        return _completed(args, 1, stderr=f"unexpected call: {args}")

    return run


def _present_images(monkeypatch: pytest.MonkeyPatch) -> None:
    """Every pinned image is present, and the browser's Docker calls answer the architecture."""
    from agi_maestro import ci_check

    monkeypatch.setattr(ci_check, "docker_runtime", _docker_runtime)
    monkeypatch.setattr(tool_runner, "image_present", lambda runtime, image: True)
    monkeypatch.setattr(cli, "_docker_runner", lambda runtime: _arch_runner())


def test_a_pull_with_every_image_present_asks_before_downloading_an_asset(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from test_rubrics import _cli, _tty

    _present_images(monkeypatch)
    downloads: list[str] = []

    def fake_assets(runtime: Any, specs: list[Any], *, home: Path) -> list[dict[str, Any]]:
        downloads.extend(spec.name for spec in specs)
        return []

    monkeypatch.setattr(cli, "_ensure_tool_assets", fake_assets)
    _tty(monkeypatch, typed="no")
    _cli(tmp_path, monkeypatch, ["tools", "pull", "--tool", "playwright"])

    with pytest.raises(SystemExit) as exc:
        cli.run()

    assert exc.value.code == 3
    assert downloads == []
    captured = capsys.readouterr()
    printed = captured.out + captured.err
    # The consent names every asset it would download, even though every image is already present.
    assert "axe-core 4.14.1" in printed
    assert "registry.npmjs.org" in printed
    assert "linux/amd64" in printed
    assert "download 3 pinned asset(s)" in printed


def test_a_pull_with_every_image_present_downloads_the_asset_after_the_consent(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    from test_rubrics import _cli, _tty

    _present_images(monkeypatch)
    pulled: list[str] = []
    monkeypatch.setattr(tool_runner, "pull_image", lambda runtime, image: pulled.append(image))
    downloads: list[str] = []

    def fake_assets(runtime: Any, specs: list[Any], *, home: Path) -> list[dict[str, Any]]:
        downloads.extend(spec.name for spec in specs)
        return []

    monkeypatch.setattr(cli, "_ensure_tool_assets", fake_assets)
    _tty(monkeypatch, typed="download 3 pinned asset(s)")
    _cli(tmp_path, monkeypatch, ["tools", "pull", "--tool", "playwright", "--json"])

    cli.run()

    payload = json.loads(capsys.readouterr().out)
    assert payload["pulled"] == []
    assert downloads == ["playwright"]
    assert pulled == []


# --- the retention ----------------------------------------------------------------------------------------------------

def test_screenshots_are_pruned_by_their_own_limit(tmp_path: Path) -> None:
    from datetime import datetime, timedelta, timezone

    from agi_maestro import maintenance

    home = tmp_path / "home"
    initialize(tmp_path / "database" / "agi-maestro.db")
    folder = ui_check.screenshots_dir(home, RUN_ID)
    folder.mkdir(parents=True)
    old = folder / "old.png"
    old.write_bytes(b"x")
    stamp = (datetime.now(timezone.utc) - timedelta(days=90)).timestamp()
    os.utime(old, (stamp, stamp))
    fresh = folder / "fresh.png"
    fresh.write_bytes(b"y")

    document = maintenance.prune(
        tmp_path / "database" / "agi-maestro.db",
        home,
        config={"retention": {"screenshot_days": 30}},
    )

    assert document["categories"]["screenshots"]["count"] == 1
    assert not old.exists()
    assert fresh.exists()



# --- found by the live run against the real image --------------------------------------------------------------------

def test_a_pinned_size_lets_a_large_asset_download_and_refuses_any_other_length(tmp_path: Path) -> None:
    """The browser's wheel is 54 MB: a 16 MB bound refused it live; a pinned size is the exact bound instead."""
    big = b"w" * (tool_runner.MAX_ASSET_BYTES + 10)
    data = tool_runner._download_bytes(
        "https://files.pythonhosted.org/x.whl", opener=FakeOpener(big), expected_size=len(big)
    )
    assert len(data) == len(big)

    with pytest.raises(ValueError, match="larger than"):
        tool_runner._download_bytes("https://files.pythonhosted.org/x.whl", opener=FakeOpener(big))
    with pytest.raises(ValueError, match="not the pinned"):
        tool_runner._download_bytes(
            "https://files.pythonhosted.org/x.whl", opener=FakeOpener(b"short"), expected_size=10
        )
    with pytest.raises(ValueError, match="larger than 4 bytes"):
        tool_runner._download_bytes(
            "https://files.pythonhosted.org/x.whl", opener=FakeOpener(b"too long"), expected_size=4
        )


def test_every_pinned_browser_asset_carries_its_exact_size() -> None:
    spec = tool_runner.load_tools()["playwright"]
    sizes = {(asset.name, asset.platform): asset.size for asset in spec.assets}
    assert sizes[("playwright", "linux/amd64")] == 54398060
    assert sizes[("greenlet", "linux/amd64")] == 621404
    assert all(size > 0 for size in sizes.values())


def test_the_runner_imports_the_real_package_shape(monkeypatch: pytest.MonkeyPatch) -> None:
    """Found live: a class body could not see the function's local `sync_playwright` (NameError in the image)."""
    import types

    marker = object()
    sync_api = types.ModuleType("playwright.sync_api")
    sync_api.sync_playwright = lambda: marker  # type: ignore[attr-defined]
    package = types.ModuleType("playwright")
    package.sync_api = sync_api  # type: ignore[attr-defined]
    monkeypatch.setitem(sys.modules, "playwright", package)
    monkeypatch.setitem(sys.modules, "playwright.sync_api", sync_api)

    module = ui_runner._import_playwright()

    assert module.sync_playwright() is marker


def test_chromium_network_messages_are_never_console_errors() -> None:
    """Found live: every broken link logged `Failed to load resource: ... 404`, a 4xx in disguise."""
    run = ui_runner._Run(_job(), FakePlaywright(FakeSite(pages={f"{BASE_URL}/": {"status": 200}})))

    class _Page:
        url = f"{BASE_URL}/about"

    run._on_console(_Page(), FakeConsole("error", "Failed to load resource: the server responded with a status of 404"))
    run._on_console(_Page(), FakeConsole("error", "Failed to load resource: net::ERR_FAILED"))
    run._on_console(_Page(), FakeConsole("error", "TypeError: cart is undefined"))

    kinds = [(hit["kind"], hit.get("message")) for hit in run.hits]
    assert kinds == [("console_error", "TypeError: cart is undefined")]


def test_the_browser_reaches_the_app_by_a_name_that_is_never_a_top_level_domain() -> None:
    """Found live: Chromium forced `http://app:8080` to HTTPS (`app` is an HSTS-preloaded TLD)."""
    from agi_maestro.runtime_context import sandbox as sandbox_module

    job = ui_check.job_document(_context(), [], screenshots=False)
    assert job["base_url"].startswith(f"http://{sandbox_module.TARGET_ALIAS}:")
    assert "-" in sandbox_module.TARGET_ALIAS



def test_axe_runs_only_on_pages_that_answered_2xx() -> None:
    """Found live: axe flagged the server's default 404/500 page (`document-title`, `html-has-lang`) on every link."""
    violation = [{"id": "document-title", "impact": "serious", "nodes": [{"target": ["html"]}]}]
    site = FakeSite(
        pages={
            f"{BASE_URL}/": {"status": 200, "links": [f"{BASE_URL}/missing", f"{BASE_URL}/boom"]},
            f"{BASE_URL}/missing": {"status": 404},
            f"{BASE_URL}/boom": {"status": 500},
        },
        axe={
            f"{BASE_URL}/": violation,
            f"{BASE_URL}/missing": violation,
            f"{BASE_URL}/boom": violation,
        },
    )

    document = _run(site)

    a11y = [hit for hit in document["hits"] if hit["kind"] == "a11y"]
    assert [hit["where"] for hit in a11y] == ["/"]



def test_a_holder_whose_mounts_read_null_has_no_mount() -> None:
    """Docker may answer `null` for a mountless container: no mount, so the holder is re-created, never a failure."""

    def run(args: list[str], timeout: float) -> Any:
        return _completed(args, 0, stdout="null\n")

    assert ui_assets.holder_mounts(run, "agimaestro-keep-playwright") == []
