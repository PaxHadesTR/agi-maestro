"""The browser runner (ADR 0017 §2): the crawl, the declared flows and their findings.

This script runs **inside** the browser container, never on the host. It is self-contained: the standard library
plus the ``playwright`` package from ``/agimaestro-site``, and it must not import ``agi_maestro``. It is mounted
read-only at ``/agimaestro/ui_runner.py`` and invoked as::

    python /agimaestro/ui_runner.py '<job json>'

The job is one argv JSON string (the last argument). Stdin is read instead when no argument is given, which is what a
hand run does; the program always passes the argv form, because ``docker_argv`` already uses stdin for the WSL
argument trick and the two must never compete for it.

The job::

    {
      "base_url": "http://app:8000",
      "start_path": "/",
      "depth": 2, "max_pages": 30, "max_query_variants": 5,
      "page_timeout_ms": 15000, "network_quiet_ms": 2000,
      "pages": ["/checkout", "/cart"],
      "crawl": false,
      "flows": [{"name": "sign-in", "start": "/login", "steps": [...], "timeout": 30}],
      "axe_path": "/agimaestro/axe.min.js",
      "screenshots": false
    }

``pages`` is optional: when it is given, those relative paths are the pages the run visits, in order, and the crawl
follows no link (the recheck of a fix names exactly the pages its finding listed). Without it the crawl starts at
``start_path`` and follows same-origin links. ``crawl`` is optional and defaults to true: ``false`` visits no page at
all unless the job names its ``pages``, and runs only the flows, which is what a recheck of a flows-only finding needs
(an empty page list is "no page", never "crawl").

What it does:

- launches Chromium headless with ``--no-sandbox`` (the container is the sandbox) and never
  ``--disable-dev-shm-usage`` (the container gets a bounded ``/dev/shm``);
- refuses any request whose origin is not ``base_url``'s: route interception aborts cross-origin requests, so nothing
  leaves even if the network allowed it;
- crawls same-origin links, normalizing each URL (the fragment is dropped, and at most five distinct query variants of
  a path are kept), and records per page the responses from the app origin with status >= 500, the uncaught page
  errors, the console messages of type ``error`` and the axe-core violations of impact ``critical`` or ``serious``;
  every hit carries ``at``, the container's clock in UTC epoch milliseconds, which is what the check correlates with
  the application's log frames;
- runs each declared flow: ``goto`` a relative path, ``click``/``fill``/``press`` a selector, ``expect_status`` checks
  the last navigation's status. A step that fails ends that flow with a ``flow_failed`` hit naming the step index and
  kind, never the page text; every hit a flow produces is named ``flow:<name>``, so a finding says which flow saw it;
- never reports a 4xx from the crawl;
- prints ONE JSON document on stdout::

    {"pages": [...], "page_statuses": {"/checkout": 200}, "hits": [{"kind": ..., "where": ..., "at": ...,
                               "route": ..., "status": ..., "rule": ..., "impact": ..., "selector": ...,
                               "message": ...}], "screenshots": [{"where": ..., "png_base64": ...}]}

  at most :data:`MAX_HITS` hits and :data:`MAX_SCREENSHOTS` screenshots, each message bounded to
  :data:`MAX_MESSAGE_CHARS` characters and each screenshot to :data:`MAX_SCREENSHOT_BYTES` bytes. A screenshot is kept
  only for a page or a flow that produced a hit: a hit-free page is never captured. ``page_statuses`` is each visited
  page's own status, ``None`` for a page that could not be loaded: the recheck reads it to tell a page that still
  answers from one that is gone. ``truncated`` says the hit cap dropped a hit, and ``page_capped`` says the page cap
  ended the crawl with pages it never visited: a run that saw less than the whole application cannot report that an
  earlier hit is gone, so the finder reads both before it resolves anything.

The import of ``playwright`` is guarded so the module can be imported for its tests without the package: the tests
pass a fake module to :func:`run_job` and never start a browser.
"""

from __future__ import annotations

import base64
import json
import sys
import time
import types
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit, urlunsplit

# The bounds of one run (ADR 0017 §2).
MAX_HITS = 2000
MAX_MESSAGE_CHARS = 2048
MAX_SCREENSHOT_BYTES = 512 * 1024
MAX_SCREENSHOTS = 50
DEFAULT_DEPTH = 2
DEFAULT_MAX_PAGES = 30
DEFAULT_MAX_QUERY_VARIANTS = 5
DEFAULT_PAGE_TIMEOUT_MS = 15000
DEFAULT_NETWORK_QUIET_MS = 2000
DEFAULT_FLOW_TIMEOUT_SECONDS = 60
DEFAULT_AXE_PATH = "/agimaestro/axe.min.js"

# The hit kinds the program turns into findings.
HTTP_5XX = "http_5xx"
PAGE_ERROR = "page_error"
CONSOLE_ERROR = "console_error"
# The prefix of Chromium's own console message for a failed network request; never a console_error hit.
NETWORK_CONSOLE_PREFIX = "Failed to load resource:"
A11Y = "a11y"
FLOW_STATUS = "flow_status"
FLOW_FAILED = "flow_failed"
HIT_KINDS: tuple[str, ...] = (HTTP_5XX, PAGE_ERROR, CONSOLE_ERROR, A11Y, FLOW_STATUS, FLOW_FAILED)
# The axe impacts the program keeps: a minor or moderate violation is not a finding (ADR 0017 §2).
KEPT_IMPACTS: tuple[str, ...] = ("critical", "serious")
# The step kinds a flow may declare.
STEP_KINDS: tuple[str, ...] = ("goto", "click", "fill", "press", "expect_status")


class JobError(ValueError):
    """The job cannot be run: the message is the reason the program records."""


# --- URLs -------------------------------------------------------------------------------------------------------------

def origin_of(url: str) -> str:
    """``scheme://host[:port]`` of one URL, lower-cased, with no path and no credentials."""
    parts = urlsplit(str(url or ""))
    host = (parts.hostname or "").lower()
    if not parts.scheme or not host:
        return ""
    port = f":{parts.port}" if parts.port else ""
    return f"{parts.scheme.lower()}://{host}{port}"


def normalize_url(url: str, base_url: str) -> str | None:
    """One absolute URL of the app's origin, with the fragment dropped; ``None`` for anything else.

    A relative URL is resolved against ``base_url``. A URL of another origin, a scheme other than http or https, and
    a URL without a host are refused, so the crawl can never leave the application.
    """
    text = str(url or "").strip()
    if not text:
        return None
    base = urlsplit(str(base_url or ""))
    parts = urlsplit(text)
    if not parts.scheme and not parts.netloc:
        if not text.startswith("/"):
            text = "/" + text
        parts = urlsplit(f"{base.scheme}://{base.netloc}{text}")
    if parts.scheme.lower() not in ("http", "https"):
        return None
    if origin_of(urlunsplit(parts)) != origin_of(str(base_url or "")):
        return None
    path = parts.path or "/"
    return urlunsplit((parts.scheme.lower(), parts.netloc.lower(), path, parts.query, ""))


def route_of(url: str) -> str:
    """The normalized route of one URL: its path, with the query dropped."""
    parts = urlsplit(str(url or ""))
    return parts.path or "/"


def path_key(url: str) -> str:
    """The key a query variant is counted under: the path alone."""
    return route_of(url)


def query_of(url: str) -> str:
    """The query string of one URL, without the ``?``."""
    return urlsplit(str(url or "")).query


# --- the job ----------------------------------------------------------------------------------------------------------

def _int_field(job: Mapping[str, Any], name: str, default: int, *, minimum: int, maximum: int) -> int:
    """One integer bound of the job, clamped into ``minimum..maximum``; a bad value is the default."""
    raw = job.get(name, default)
    if isinstance(raw, bool) or not isinstance(raw, int):
        return default
    return max(minimum, min(maximum, int(raw)))


def _flows(job: Mapping[str, Any]) -> list[dict[str, Any]]:
    """The declared flows, validated: a name, a relative start, 1-20 steps and a timeout in seconds."""
    raw = job.get("flows") or []
    if not isinstance(raw, list):
        raise JobError("the job's flows must be an array")
    flows: list[dict[str, Any]] = []
    for index, entry in enumerate(raw):
        if not isinstance(entry, Mapping):
            raise JobError(f"flows[{index}] must be an object")
        name = str(entry.get("name") or "").strip()
        if not name:
            raise JobError(f"flows[{index}] has no name")
        start = str(entry.get("start") or "").strip()
        if not start.startswith("/") or start.startswith("//"):
            raise JobError(f"flows[{index}] start must be a relative path")
        steps = entry.get("steps") or []
        if not isinstance(steps, list) or not steps:
            raise JobError(f"flows[{index}] has no steps")
        checked: list[dict[str, Any]] = []
        for position, step in enumerate(steps):
            if not isinstance(step, Mapping):
                raise JobError(f"flows[{index}].steps[{position}] must be an object")
            present = [kind for kind in STEP_KINDS if kind in step]
            if len(present) != 1:
                raise JobError(
                    f"flows[{index}].steps[{position}] must hold exactly one of {', '.join(STEP_KINDS)}"
                )
            checked.append({present[0]: step[present[0]]})
        timeout = entry.get("timeout", DEFAULT_FLOW_TIMEOUT_SECONDS)
        if isinstance(timeout, bool) or not isinstance(timeout, int) or timeout <= 0:
            timeout = DEFAULT_FLOW_TIMEOUT_SECONDS
        flows.append({"name": name, "start": start, "steps": checked, "timeout": int(timeout)})
    return flows


def _pages(job: Mapping[str, Any]) -> list[str]:
    """The explicit pages a job visits instead of crawling: relative paths, deduplicated, in declaration order."""
    raw = job.get("pages") or []
    if not isinstance(raw, list):
        raise JobError("the job's pages must be an array")
    pages: list[str] = []
    for index, entry in enumerate(raw):
        text = str(entry or "").strip()
        if not text.startswith("/") or text.startswith("//"):
            raise JobError(f"pages[{index}] must be a relative path")
        if text not in pages:
            pages.append(text)
    return pages


def job_document(job: Mapping[str, Any]) -> dict[str, Any]:
    """The job with every bound resolved and every flow validated; a bad job is a :class:`JobError`."""
    if not isinstance(job, Mapping):
        raise JobError("the job must be a JSON object")
    base_url = str(job.get("base_url") or "").strip()
    if origin_of(base_url) == "":
        raise JobError("the job's base_url must be an absolute http(s) URL")
    start_path = str(job.get("start_path") or "/").strip() or "/"
    if not start_path.startswith("/") or start_path.startswith("//"):
        raise JobError("the job's start_path must be a relative path")
    pages = _pages(job)
    crawl = bool(job.get("crawl", True))
    return {
        "base_url": base_url,
        "start_path": start_path,
        # A job that names its pages visits exactly those and follows no link: the recheck of a fix is bounded to the
        # pages its finding listed, so its depth is 0 whatever the job says. A job that turns the crawl off and names
        # no page visits nothing and runs only its flows: an empty page list is "no page", never "crawl".
        "depth": 0 if pages or not crawl else _int_field(job, "depth", DEFAULT_DEPTH, minimum=0, maximum=10),
        "max_pages": _int_field(job, "max_pages", DEFAULT_MAX_PAGES, minimum=1, maximum=200),
        "max_query_variants": _int_field(
            job, "max_query_variants", DEFAULT_MAX_QUERY_VARIANTS, minimum=1, maximum=50
        ),
        "page_timeout_ms": _int_field(
            job, "page_timeout_ms", DEFAULT_PAGE_TIMEOUT_MS, minimum=1000, maximum=120000
        ),
        "network_quiet_ms": _int_field(
            job, "network_quiet_ms", DEFAULT_NETWORK_QUIET_MS, minimum=0, maximum=30000
        ),
        "pages": pages,
        "crawl": crawl,
        "flows": _flows(job),
        "axe_path": str(job.get("axe_path") or DEFAULT_AXE_PATH),
        "screenshots": bool(job.get("screenshots")),
    }


# --- the run ----------------------------------------------------------------------------------------------------------

class _Run:
    """One crawl and its flows: the visited pages, the hits and (when asked) the screenshots."""

    def __init__(self, job: Mapping[str, Any], playwright: Any) -> None:
        self.job = dict(job)
        self.playwright = playwright
        self.base_url = str(job["base_url"])
        self.origin = origin_of(self.base_url)
        self.pages: list[str] = []
        self.page_statuses: dict[str, int | None] = {}
        self.hits: list[dict[str, Any]] = []
        self.screenshots: list[dict[str, Any]] = []
        self._query_variants: dict[str, set[str]] = {}
        self._seen_pages: set[str] = set()
        self._screenshot_pages: set[str] = set()
        self._flow_where: str | None = None
        self._truncated = False
        self._page_capped = False

    # --- the hits ----------------------------------------------------------------------------------------------------

    def add_hit(self, kind: str, where: str, **fields: Any) -> None:
        """Record one hit, bounded to :data:`MAX_HITS` and to :data:`MAX_MESSAGE_CHARS` of message.

        Every hit carries ``at``: the container's clock in UTC epoch milliseconds (``time.time()``), which is what the
        check correlates with the application's log frames to give the hit a verified file pointer (ADR 0017 §2).
        """
        if len(self.hits) >= MAX_HITS:
            self._truncated = True
            return
        hit: dict[str, Any] = {"kind": kind, "where": str(where), "at": int(time.time() * 1000)}
        for key, value in fields.items():
            if value is None:
                continue
            if key == "message":
                hit[key] = str(value)[:MAX_MESSAGE_CHARS]
            else:
                hit[key] = value
        self.hits.append(hit)

    def document(self) -> dict[str, Any]:
        """The one JSON document the runner prints."""
        return {
            "pages": list(self.pages),
            # Each visited page's own status, so a recheck can tell a page that still answers from one that is gone:
            # ``None`` is a page that could not be loaded at all.
            "page_statuses": dict(self.page_statuses),
            "hits": list(self.hits),
            "screenshots": list(self.screenshots),
            "truncated": bool(self._truncated),
            # The crawl stopped at its page cap with pages it never visited: the run saw a part of the application,
            # so a hit it does not report is not necessarily gone (the finder reads this before resolving one).
            "page_capped": bool(self._page_capped),
        }

    # --- the browser -------------------------------------------------------------------------------------------------

    def run(self) -> dict[str, Any]:
        """Launch Chromium, crawl, run the flows and answer the document."""
        with self.playwright.sync_playwright() as manager:
            browser = manager.chromium.launch(headless=True, args=["--no-sandbox"])
            try:
                context = browser.new_context()
                self._crawl(context)
                for flow in self.job["flows"]:
                    self._run_flow(context, flow)
            finally:
                browser.close()
        return self.document()

    def _route(self, route: Any, request: Any) -> None:
        """Abort every request whose origin is not the app's; let the app's own through."""
        url = str(getattr(request, "url", "") or "")
        if origin_of(url) == self.origin:
            route.continue_()
            return
        route.abort()

    def _new_page(self, context: Any) -> Any:
        """One page with the collectors attached: responses, page errors and console errors."""
        page = context.new_page()
        page.on("response", lambda response: self._on_response(page, response))
        page.on("pageerror", lambda error: self._on_page_error(page, error))
        page.on("console", lambda message: self._on_console(page, message))
        return page

    def _where(self, page: Any) -> str:
        """Where a hit happened: the flow's name while a flow runs, else the page's own path.

        The start path stands in when the page has no URL yet. A flow's hits are named ``flow:<name>``, so a finding
        says which flow saw them, never which page the flow happened to be on.
        """
        if self._flow_where is not None:
            return self._flow_where
        url = normalize_url(str(getattr(page, "url", "") or ""), self.base_url)
        return route_of(url) if url else self.job["start_path"]

    def _on_response(self, page: Any, response: Any) -> None:
        """A response from the app's origin with status >= 500 is a hit; a 4xx never is."""
        url = str(getattr(response, "url", "") or "")
        if origin_of(url) != self.origin:
            return
        try:
            status = int(getattr(response, "status", 0) or 0)
        except (TypeError, ValueError):
            return
        if status < 500:
            return
        self.add_hit(HTTP_5XX, self._where(page), route=route_of(url), status=status)

    def _on_page_error(self, page: Any, error: Any) -> None:
        """An uncaught page error is a hit, with the error's own text."""
        message = getattr(error, "message", None) or str(error)
        self.add_hit(PAGE_ERROR, self._where(page), message=message)

    def _on_console(self, page: Any, message: Any) -> None:
        """A console message of type ``error`` is a hit; every other type is ignored.

        Chromium's own network messages (``Failed to load resource: ...``) are dropped: a 5xx is already its own
        ``http_5xx`` hit, and the crawl never reports a 4xx (ADR 0017 §2), which those messages would otherwise do for
        every broken link (found live). Only what the page's own code logs is a console error.
        """
        if str(getattr(message, "type", "") or "") != "error":
            return
        text = getattr(message, "text", None)
        if callable(text):
            text = text()
        if str(text or "").startswith(NETWORK_CONSOLE_PREFIX):
            return
        self.add_hit(CONSOLE_ERROR, self._where(page), message=text or "")

    # --- the crawl ---------------------------------------------------------------------------------------------------

    def _crawl(self, context: Any) -> None:
        """Breadth-first over same-origin links, at most ``depth`` deep and ``max_pages`` pages in all.

        The context's route guard is installed here, before the first navigation: every request whose origin is not
        the app's is aborted, so neither the crawl nor the flows that follow it can leave the application. A job that
        names its ``pages`` visits exactly those, in order, and follows no link: the depth is 0 for such a job. A job
        that turns the crawl off and names no page visits nothing, so only its flows run.
        """
        context.route("**/*", self._route)
        seeds = [str(page) for page in self.job.get("pages") or []]
        if not seeds:
            # A job that turns the crawl off visits no page at all: only its flows run. A job that names its pages
            # visits exactly those whatever ``crawl`` says, because that is not a crawl.
            if not self.job.get("crawl", True):
                return
            seeds = [str(self.job["start_path"])]
        queue: list[tuple[str, int]] = []
        for seed in seeds:
            start = normalize_url(seed, self.base_url)
            if start is None:
                raise JobError(f"the job's page {seed!r} is not on the app's origin")
            queue.append((start, 0))
        while queue and len(self.pages) < int(self.job["max_pages"]):
            url, depth = queue.pop(0)
            if not self._claim(url):
                continue
            page = self._new_page(context)
            try:
                self._visit(page, url)
                if depth < int(self.job["depth"]):
                    for link in self._links(page):
                        target = normalize_url(link, self.base_url)
                        if target is None or target in self._seen_pages:
                            continue
                        queue.append((target, depth + 1))
            finally:
                page.close()
        # The loop is over either because the queue ran dry or because the page cap ended it: when URLs it never
        # visited are left the run saw a part of the application, and the finder must not call an unseen hit gone.
        if queue and any(target not in self._seen_pages for target, _ in queue):
            self._page_capped = True

    def _claim(self, url: str) -> bool:
        """Whether this URL is a page the crawl visits: a new path, or a new query variant of a known one."""
        key = path_key(url)
        variants = self._query_variants.setdefault(key, set())
        query = query_of(url)
        if query and query not in variants and len(variants) >= int(self.job["max_query_variants"]):
            return False
        if url in self._seen_pages:
            return False
        if query:
            variants.add(query)
        self._seen_pages.add(url)
        self.pages.append(route_of(url))
        return True

    def _visit(self, page: Any, url: str) -> None:
        """Load one page, record its status, wait for the network to go quiet, run axe and capture a hit.

        The status is recorded for every page, ``None`` when the page cannot be loaded at all: the recheck reads it
        to tell a page that still answers from one that is gone.
        """
        before = len(self.hits)
        try:
            response = page.goto(url, wait_until="load", timeout=int(self.job["page_timeout_ms"]))
        except Exception as exc:  # noqa: BLE001 - a page that cannot load is a hit, never a crash
            self.page_statuses[route_of(url)] = None
            self.add_hit(PAGE_ERROR, route_of(url), message=f"the page could not be loaded: {exc}")
            return
        self.page_statuses[route_of(url)] = _status_of(response)
        self._settle(page)
        # Accessibility is judged on the application's pages, not on an error response's body: a 4xx is never
        # reported by the crawl, and a 5xx is already its own hit (found live: axe flagged the server's default error
        # page, `document-title` and `html-has-lang`, on every broken link).
        if _is_success(_status_of(response)):
            self._axe(page, route_of(url))
        if len(self.hits) > before:
            self._screenshot(page, route_of(url))

    def _settle(self, page: Any) -> None:
        """Wait for the network to go quiet, bounded by the page's own timeout; a timeout is not a failure."""
        quiet = int(self.job["network_quiet_ms"])
        if quiet <= 0:
            return
        try:
            page.wait_for_load_state("networkidle", timeout=quiet)
        except Exception:  # noqa: BLE001 - a page that never goes quiet is still a page
            return

    def _links(self, page: Any) -> list[str]:
        """Every ``href`` of the page's anchors, as the page reports them."""
        try:
            found = page.evaluate(
                "() => Array.from(document.querySelectorAll('a[href]'), (a) => a.getAttribute('href'))"
            )
        except Exception:  # noqa: BLE001 - a page without a DOM has no links
            return []
        if not isinstance(found, list):
            return []
        return [str(item) for item in found if isinstance(item, str)]

    def _axe(self, page: Any, where: str) -> None:
        """Inject axe-core, run it, and keep the critical and serious violations with their selectors."""
        try:
            page.add_script_tag(path=str(self.job["axe_path"]))
            result = page.evaluate("() => axe.run()")
        except Exception:  # noqa: BLE001 - a page axe cannot run on reports no violation
            return
        if not isinstance(result, Mapping):
            return
        violations = result.get("violations")
        if not isinstance(violations, list):
            return
        for violation in violations:
            if not isinstance(violation, Mapping):
                continue
            impact = str(violation.get("impact") or "")
            if impact not in KEPT_IMPACTS:
                continue
            rule = str(violation.get("id") or "")
            nodes = violation.get("nodes")
            if not isinstance(nodes, list) or not nodes:
                self.add_hit(A11Y, where, rule=rule, impact=impact, selector="")
                continue
            for node in nodes:
                if not isinstance(node, Mapping):
                    continue
                self.add_hit(
                    A11Y, where, rule=rule, impact=impact, selector=_selector_of(node.get("target"))
                )

    def _screenshot(self, page: Any, where: str) -> None:
        """Keep one screenshot per page, when the job asks for them and the page has not been captured yet."""
        if not self.job["screenshots"]:
            return
        if where in self._screenshot_pages or len(self.screenshots) >= MAX_SCREENSHOTS:
            return
        try:
            data = page.screenshot(type="png")
        except Exception:  # noqa: BLE001 - a page that cannot be captured keeps no screenshot
            return
        if not isinstance(data, (bytes, bytearray)) or not data:
            return
        if len(data) > MAX_SCREENSHOT_BYTES:
            return
        self._screenshot_pages.add(where)
        self.screenshots.append(
            {"where": where, "png_base64": base64.b64encode(bytes(data)).decode("ascii")}
        )

    # --- the flows ---------------------------------------------------------------------------------------------------

    def _run_flow(self, context: Any, flow: Mapping[str, Any]) -> None:
        """Run one declared flow, bounded by its own timeout; a failing step ends it with a ``flow_failed`` hit."""
        name = str(flow["name"])
        where = f"flow:{name}"
        page = self._new_page(context)
        last_status: int | None = None
        before = len(self.hits)
        self._flow_where = where
        try:
            start = normalize_url(str(flow["start"]), self.base_url)
            if start is None:
                self.add_hit(FLOW_FAILED, where, selector=f"{where}:0", message="the flow's start is not on the app's origin")
                return
            try:
                response = page.goto(
                    start, wait_until="load", timeout=int(flow["timeout"]) * 1000
                )
                last_status = _status_of(response)
            except Exception as exc:  # noqa: BLE001 - a start that cannot load fails the flow
                self.add_hit(
                    FLOW_FAILED, where, selector=f"{where}:0", message=f"the flow's start could not be loaded: {exc}"
                )
                return
            self._settle(page)
            if _is_success(last_status):
                self._axe(page, where)
            for index, step in enumerate(flow["steps"], start=1):
                kind = next(iter(step))
                value = step[kind]
                try:
                    if kind == "goto":
                        target = normalize_url(str(value), self.base_url)
                        if target is None:
                            raise JobError("the goto path is not on the app's origin")
                        response = page.goto(
                            target, wait_until="load", timeout=int(flow["timeout"]) * 1000
                        )
                        last_status = _status_of(response)
                        self._settle(page)
                        if _is_success(last_status):
                            self._axe(page, where)
                    elif kind == "click":
                        page.click(str(value), timeout=int(flow["timeout"]) * 1000)
                    elif kind == "fill":
                        page.fill(
                            str(value.get("selector")),
                            str(value.get("value")),
                            timeout=int(flow["timeout"]) * 1000,
                        )
                    elif kind == "press":
                        page.press(
                            str(value.get("selector")),
                            str(value.get("key")),
                            timeout=int(flow["timeout"]) * 1000,
                        )
                    else:
                        expected = int(value)
                        if last_status is None or last_status != expected:
                            self.add_hit(
                                FLOW_STATUS,
                                where,
                                selector=f"{where}:{index}",
                                status=last_status,
                                message=f"expected {expected}, got {last_status}",
                            )
                except Exception:  # noqa: BLE001 - a failing step ends the flow, never the run
                    self.add_hit(
                        FLOW_FAILED,
                        where,
                        selector=f"{where}:{index}",
                        message=f"step {index} ({kind}) failed",
                    )
                    return
        finally:
            if len(self.hits) > before:
                self._screenshot(page, where)
            self._flow_where = None
            page.close()


def _selector_of(target: Any) -> str:
    """The first selector of one axe node's ``target``, or an empty string when it has none."""
    if isinstance(target, str):
        return target
    if isinstance(target, (list, tuple)) and target:
        return str(target[0])
    return ""


def _is_success(status: int | None) -> bool:
    """Whether a page is judged for accessibility: a 2xx answer, or one whose status is unknown.

    An error response's body is the server's error page, not the application's: axe on it flags the server's
    default page on every broken link (found live), and the status itself is already reported or deliberately not.
    """
    return status is None or 200 <= int(status) < 300


def _status_of(response: Any) -> int | None:
    """The HTTP status of a navigation's response, or ``None`` when the navigation had none."""
    if response is None:
        return None
    try:
        return int(getattr(response, "status", 0) or 0)
    except (TypeError, ValueError):
        return None


# --- the entry point --------------------------------------------------------------------------------------------------

def run_job(job: Mapping[str, Any], playwright: Any = None) -> dict[str, Any]:
    """Run one job with the given ``playwright`` module (the real one when it is ``None``) and answer the document."""
    document = job_document(job)
    module = playwright if playwright is not None else _import_playwright()
    return _Run(document, module).run()


def _import_playwright() -> Any:
    """The ``playwright`` package, imported only when a real run needs it.

    The import is guarded so this module can be imported for its tests without the package: the tests pass a fake
    module to :func:`run_job` and never start a browser.
    """
    try:
        import playwright.sync_api  # noqa: F401 - imported for its side effect: the package must be there
    except ImportError as exc:  # pragma: no cover - the image always ships it
        raise JobError(
            "the playwright package is not importable; the site volume is not mounted at /agimaestro-site"
        ) from exc
    from playwright.sync_api import sync_playwright

    # The one attribute `_Run` uses, so the real package and a fake look the same. A class body cannot see this
    # function's local name (found live: a NameError inside the real image), so the attribute is set on an instance.
    module = types.SimpleNamespace(sync_playwright=sync_playwright)
    return module


def main(argv: Sequence[str] | None = None) -> int:
    """Read the job, run it and print the one JSON document; a bad job prints an error document and exits 2."""
    arguments = list(sys.argv[1:] if argv is None else argv)
    try:
        raw = arguments[0] if arguments else sys.stdin.read()
        job = json.loads(raw)
        document = run_job(job)
    except (JobError, ValueError) as exc:
        print(json.dumps({"error": str(exc)[:MAX_MESSAGE_CHARS]}, sort_keys=True))
        return 2
    print(json.dumps(document, sort_keys=True))
    return 0


if __name__ == "__main__":  # pragma: no cover - the container runs this
    raise SystemExit(main())
