"""ADR 0015 §6: notifications — the outbox, the desktop channel, the webhook and the secret file.

Every channel is faked here: the runner that would start PowerShell, ``notify-send`` or ``osascript``; the HTTP opener
the webhook would use; the DNS resolution; and the socket and the TLS context the pinned connection uses. No test sends
a real notification, makes a real HTTP request, starts a real Engine or touches a real installation: the database is a
throw-away file under ``tmp_path`` and the secret file is a throw-away ``secrets.toml`` next to a throw-away
``config.toml``.
"""

from __future__ import annotations

import builtins
import getpass
import http.client
import ipaddress
import json
import socket
import subprocess
import sys
import urllib.error
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest
import ssl

from agi_maestro import cli, cli_exit, notifications, osplatform, paths, redaction
from agi_maestro.db import connect, initialize
from agi_maestro.engine import jobs, kinds, notify as notify_kind, runner

BASE = datetime(2030, 1, 1, 3, 0, tzinfo=timezone.utc)
PUBLIC = "93.184.216.34"
DISCORD_URL = "https://discord.com/api/webhooks/1234567890/abcdefghijklmnopqrstuvwxyzABCD"
SLACK_URL = "https://hooks.slack.com/services/T00000000/B00000000/abcdefghijklmnop"


# --- fakes and helpers -----------------------------------------------------------------------------------------------

class FakeCompleted:
    """What a fake subprocess runner returns: the exit code and the two streams."""

    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr


class RecordingRunner:
    """A fake ``subprocess.run``: records every argv and its keyword arguments, and never starts anything."""

    def __init__(self, returncode: int = 0, stdout: str = "", stderr: str = "") -> None:
        self.calls: list[dict[str, Any]] = []
        self.returncode = returncode
        self.stdout = stdout
        self.stderr = stderr

    def __call__(self, argv: list[str], **kwargs: Any) -> FakeCompleted:
        self.calls.append({"argv": list(argv), "kwargs": dict(kwargs)})
        return FakeCompleted(self.returncode, self.stdout, self.stderr)


class FakeResponse:
    """A fake HTTP response: a status and a small body, usable as a context manager."""

    def __init__(self, status: int = 200, body: bytes = b"ok") -> None:
        self.status = status
        self._body = body

    def read(self, size: int = -1) -> bytes:
        return self._body[:size] if size and size > 0 else self._body

    def __enter__(self) -> "FakeResponse":
        return self

    def __exit__(self, *exc: Any) -> bool:
        return False


class FakeOpener:
    """A fake ``urllib`` opener: records every request and answers with a fixed status or raises a fixed error."""

    def __init__(self, status: int = 200, error: BaseException | None = None) -> None:
        self.requests: list[dict[str, Any]] = []
        self.status = status
        self.error = error

    def open(self, request: Any, timeout: float | None = None) -> FakeResponse:
        self.requests.append({"request": request, "timeout": timeout})
        if self.error is not None:
            raise self.error
        return FakeResponse(self.status)


class FakeSocket:
    """A fake socket: it records that it was closed, and nothing else."""

    def __init__(self) -> None:
        self.closed = False

    def close(self) -> None:
        self.closed = True


class RecordingTLSContext:
    """A fake ``ssl.SSLContext``: records the SNI name it was asked to verify, and returns a fake TLS socket."""
    verify_mode = ssl.CERT_REQUIRED  # Python 3.11 reads both of a context it is given
    check_hostname = True

    def __init__(self) -> None:
        self.server_names: list[str | None] = []

    def wrap_socket(self, sock: Any, *, server_hostname: str | None = None, **kwargs: Any) -> FakeSocket:
        self.server_names.append(server_hostname)
        return FakeSocket()


def _resolver(*addresses: str) -> Any:
    """A fake DNS resolver: every name resolves to the addresses given, and nothing is looked up."""

    def lookup(host: str, port: int, **kwargs: Any) -> list[tuple[Any, ...]]:
        return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (address, port)) for address in addresses]

    return lookup


def _desktop(status: str = "sent", reason: str | None = None) -> Any:
    """A fake desktop channel: records the title and the body it was given."""
    calls: list[dict[str, Any]] = []

    def channel(title: str, body: str = "") -> dict[str, Any]:
        calls.append({"title": title, "body": body})
        return {"status": status, "reason": reason}

    channel.calls = calls  # type: ignore[attr-defined]
    return channel


def _webhook(status: str = "sent", reason: str | None = None) -> Any:
    """A fake webhook channel: records the address, the format and the document it was given."""
    calls: list[dict[str, Any]] = []

    def channel(url: str, *, fmt: str = "generic", document: Any = None) -> dict[str, Any]:
        calls.append({"url": url, "fmt": fmt, "document": document})
        return {"status": status, "reason": reason}

    channel.calls = calls  # type: ignore[attr-defined]
    return channel


@pytest.fixture(autouse=True)
def _no_real_restrict(monkeypatch: pytest.MonkeyPatch) -> None:
    """`restrict_to_user` would run `icacls` on Windows: the tests record the call instead of running it."""
    monkeypatch.setattr(osplatform, "restrict_to_user", lambda path: True)


@pytest.fixture(autouse=True)
def _english_delivery(monkeypatch: pytest.MonkeyPatch) -> None:
    """The machine's own language is pinned away, so the suite reads the same everywhere (ADR 0008).

    The channels take the owner's language from the operating system's UI language when the program stores none, and a
    Turkish Windows must not turn an English assertion red. Only the two machine-dependent steps are faked: the
    catalogue and the resolution order stay the real ones, and the tests that are about the localization pass
    ``language="tr"`` themselves.
    """
    from agi_maestro import notification_text
    from agi_maestro.tray import strings as tray_strings

    monkeypatch.setattr(notification_text, "_os_ui_language", lambda: None)
    monkeypatch.setattr(tray_strings, "language_preference", lambda: None)


def _db(tmp_path: Path) -> Path:
    path = tmp_path / "database" / "agi-maestro.db"
    initialize(path)
    return path


def _config_home(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    """A throw-away ``config.toml`` location, so ``secrets.toml`` lands next to it and never in a real one."""
    config = tmp_path / "config" / "config.toml"
    monkeypatch.setenv("AGI_MAESTRO_CONFIG", str(config))
    return config


def _secret_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> Path:
    _config_home(tmp_path, monkeypatch)
    return paths.secrets_path()


def _rows(db: Path) -> list[dict[str, Any]]:
    with connect(db) as conn:
        return [dict(row) for row in conn.execute("SELECT * FROM notification_outbox ORDER BY notification_id")]


def _document(**overrides: Any) -> dict[str, Any]:
    document = {
        "notification_id": 1,
        "project_key": "svc",
        "event": "REPORT_READY",
        "severity": "info",
        "title": "The report for svc is ready for review",
        "ids": {"run_id": "RUN-1"},
        "link": "reports/RUN-1",
        "created_at": "2030-01-01 03:00:00",
    }
    document.update(overrides)
    return document


def _stamp(value: datetime) -> str:
    return value.astimezone(timezone.utc).strftime(notifications.STAMP_FORMAT)


# --- the CLI helper --------------------------------------------------------------------------------------------------

def _cli(tmp_path: Path, monkeypatch: pytest.MonkeyPatch, argv: list[str]) -> Path:
    """A throw-away database and data directory, and the command line under test."""
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    monkeypatch.setattr(cli, "DB_PATH", db)
    monkeypatch.setattr(cli, "APP_HOME", tmp_path)
    monkeypatch.setattr(cli, "JSONL_PATH", tmp_path / "logs" / "audit-events.jsonl")
    monkeypatch.setattr(cli, "JSON_MODE", False)
    monkeypatch.setattr(cli, "_DOCUMENT_PRINTED", False)
    monkeypatch.setattr("agi_maestro.model_registry.configure_routing_store", lambda *args, **kwargs: None)
    monkeypatch.setattr(sys, "argv", ["cli.py", *argv])
    return db


# --- the outbox ------------------------------------------------------------------------------------------------------

@pytest.mark.parametrize("event", notifications.EVENTS)
def test_each_event_writes_one_row_with_the_right_fields(tmp_path: Path, event: str) -> None:
    db = _db(tmp_path)
    config = {"notifications": {"events": list(notifications.EVENTS)}}

    document = notifications.notify(
        db,
        event=event,
        project_key="svc",
        severity="warning",
        title="A short sentence the program built",
        ids={"run_id": "RUN-1", "job_id": "JOB-1"},
        link="reports/RUN-1",
        config=config,
        now=BASE,
    )

    assert document is not None
    rows = _rows(db)
    assert len(rows) == 1
    row = rows[0]
    assert row["event"] == event
    assert row["event_type"] == event
    assert row["severity"] == "warning"
    assert row["project_key"] == "svc"
    assert row["attempts"] == 0
    assert row["last_error"] is None
    payload = json.loads(row["payload"])
    assert payload["title"] == "A short sentence the program built"
    assert payload["ids"] == {"run_id": "RUN-1", "job_id": "JOB-1"}
    assert payload["link"] == "reports/RUN-1"
    # The row carries the program's own fields and nothing else: no code, no evidence, no secret.
    assert set(payload) == {"title", "ids", "link"}
    channels = json.loads(row["channels_json"])
    assert channels["desktop"]["state"] == "pending"
    assert channels["webhook"]["state"] == "skipped"


def test_a_title_that_looks_like_a_secret_is_scrubbed(tmp_path: Path) -> None:
    db = _db(tmp_path)

    notifications.notify(
        db,
        event=notifications.REPORT_READY,
        project_key="svc",
        severity="info",
        title="The report for svc is ready (sk-abcdefghijklmnopqrstuvwxyz)",
        ids={"run_id": "RUN-1"},
        link=None,
        config={"notifications": {"events": ["REPORT_READY"]}},
        now=BASE,
    )

    payload = json.loads(_rows(db)[0]["payload"])
    assert "sk-abcdefghijklmnopqrstuvwxyz" not in payload["title"]
    assert redaction.REDACTED in payload["title"]


def test_the_same_event_and_ids_within_ten_minutes_give_one_row(tmp_path: Path) -> None:
    db = _db(tmp_path)
    config = {"notifications": {"events": ["REPORT_READY"]}}

    first = notifications.notify(
        db, event="REPORT_READY", project_key="svc", severity="info", title="The report is ready",
        ids={"run_id": "RUN-1"}, link=None, config=config, now=BASE,
    )
    second = notifications.notify(
        db, event="REPORT_READY", project_key="svc", severity="info", title="The report is ready",
        ids={"run_id": "RUN-1"}, link=None, config=config, now=BASE + timedelta(minutes=9),
    )

    assert first is not None and second is not None
    assert second["deduplicated"] is True
    assert second["notification_id"] == first["notification_id"]
    assert len(_rows(db)) == 1

    third = notifications.notify(
        db, event="REPORT_READY", project_key="svc", severity="info", title="The report is ready",
        ids={"run_id": "RUN-1"}, link=None, config=config, now=BASE + timedelta(minutes=11),
    )
    assert third is not None and third["deduplicated"] is False
    assert len(_rows(db)) == 2


def test_a_different_id_is_a_different_row(tmp_path: Path) -> None:
    db = _db(tmp_path)
    config = {"notifications": {"events": ["REPORT_READY"]}}

    notifications.notify(db, event="REPORT_READY", project_key="svc", severity="info", title="a",
                         ids={"run_id": "RUN-1"}, link=None, config=config, now=BASE)
    notifications.notify(db, event="REPORT_READY", project_key="svc", severity="info", title="b",
                         ids={"run_id": "RUN-2"}, link=None, config=config, now=BASE)

    assert len(_rows(db)) == 2


def test_the_events_list_filters_delivery_but_keeps_the_row(tmp_path: Path) -> None:
    db = _db(tmp_path)

    document = notifications.notify(
        db, event="JOB_FAILED", project_key="svc", severity="error", title="The audit job failed",
        ids={"job_id": "JOB-1"}, link=None,
        config={"notifications": {"events": ["REPORT_READY"]}}, now=BASE,
    )

    assert document is not None
    assert len(_rows(db)) == 1
    channels = document["channels"]
    assert channels["desktop"]["state"] == "skipped"
    assert channels["webhook"]["state"] == "skipped"
    assert "JOB_FAILED" in channels["desktop"]["reason"]


def test_min_severity_filters_delivery(tmp_path: Path) -> None:
    db = _db(tmp_path)
    config = {"notifications": {"events": list(notifications.EVENTS), "min_severity": "error"}}

    info = notifications.notify(db, event="REPORT_READY", project_key="svc", severity="info", title="a",
                                ids={"run_id": "RUN-1"}, link=None, config=config, now=BASE)
    error = notifications.notify(db, event="JOB_FAILED", project_key="svc", severity="error", title="b",
                                 ids={"job_id": "JOB-1"}, link=None, config=config, now=BASE)

    assert info is not None and error is not None
    assert info["channels"]["desktop"]["state"] == "skipped"
    assert "min_severity" in info["channels"]["desktop"]["reason"]
    assert error["channels"]["desktop"]["state"] == "pending"


def test_a_disabled_channel_is_skipped_with_the_reason(tmp_path: Path) -> None:
    db = _db(tmp_path)

    document = notifications.notify(
        db, event="REPORT_READY", project_key="svc", severity="info", title="a", ids={"run_id": "RUN-1"},
        link=None, config={"notifications": {"desktop": False, "webhook": False}}, now=BASE,
    )

    assert document is not None
    assert document["channels"]["desktop"] == {"state": "skipped", "reason": "the desktop channel is off in [notifications]"}
    assert document["channels"]["webhook"] == {"state": "skipped", "reason": "the webhook channel is off in [notifications]"}


def test_notify_enqueues_one_notify_job(tmp_path: Path) -> None:
    db = _db(tmp_path)
    config = {"notifications": {"events": ["REPORT_READY"]}}

    notifications.notify(db, event="REPORT_READY", project_key="svc", severity="info", title="a",
                         ids={"run_id": "RUN-1"}, link=None, config=config, now=BASE)
    notifications.notify(db, event="REPORT_READY", project_key="svc", severity="info", title="b",
                         ids={"run_id": "RUN-2"}, link=None, config=config, now=BASE)

    queued = jobs.list_jobs(db, kind="notify")
    assert len(queued) == 1
    assert queued[0]["dedupe_key"] == "notify"
    assert queued[0]["state"] == jobs.QUEUED


def test_a_row_with_no_pending_channel_still_enqueues_the_one_job(tmp_path: Path) -> None:
    db = _db(tmp_path)

    notifications.notify(db, event="REPORT_READY", project_key="svc", severity="info", title="a",
                         ids={"run_id": "RUN-1"}, link=None,
                         config={"notifications": {"desktop": False, "webhook": False}}, now=BASE)

    # The job is enqueued after each row; with nothing pending it finds nothing to deliver and succeeds.
    queued = jobs.list_jobs(db, kind="notify")
    assert len(queued) == 1 and queued[0]["dedupe_key"] == "notify"


def test_notify_never_creates_a_database(tmp_path: Path) -> None:
    missing = tmp_path / "nowhere" / "agi-maestro.db"

    assert notifications.notify(missing, event="REPORT_READY", project_key="svc", severity="info", title="a",
                                ids={"run_id": "RUN-1"}, link=None, now=BASE) is None
    assert not missing.exists()


def test_an_unknown_event_or_severity_is_a_programming_error(tmp_path: Path) -> None:
    db = _db(tmp_path)

    with pytest.raises(ValueError):
        notifications.notify(db, event="NOT_AN_EVENT", project_key="svc", severity="info", title="a",
                             ids={}, link=None, now=BASE)
    with pytest.raises(ValueError):
        notifications.notify(db, event="REPORT_READY", project_key="svc", severity="loud", title="a",
                             ids={}, link=None, now=BASE)


def test_the_settings_default_to_every_event_except_measured() -> None:
    settings = notifications.settings_from_config({})

    assert settings.desktop is True
    assert settings.webhook is False
    assert settings.min_severity == "info"
    assert "MEASURED" not in settings.events
    assert set(settings.events) == set(notifications.EVENTS) - {"MEASURED"}


def test_an_unknown_event_name_in_the_config_is_dropped() -> None:
    settings = notifications.settings_from_config(
        {"notifications": {"events": ["REPORT_READY", "NOT_AN_EVENT"], "min_severity": "loud"}}
    )

    assert settings.events == ("REPORT_READY",)
    assert settings.min_severity == "info"


# --- the desktop channel ---------------------------------------------------------------------------------------------

def test_the_windows_argv_is_a_powershell_argument_list_with_no_shell() -> None:
    runner_fake = RecordingRunner()

    result = osplatform.desktop_notify("The report is ready", "Project: svc", platform="windows", runner=runner_fake)

    assert result["status"] == "sent"
    assert len(runner_fake.calls) == 1
    argv = runner_fake.calls[0]["argv"]
    assert argv[0] == "powershell"
    assert "-NoProfile" in argv and "-NonInteractive" in argv
    assert argv[-2] == "-Command"
    script = argv[-1]
    assert "ToastNotificationManager" in script
    assert "'AGI Maestro'" in script
    assert "The report is ready" in script
    assert runner_fake.calls[0]["kwargs"]["shell"] is False
    assert runner_fake.calls[0]["kwargs"]["timeout"] == osplatform.DESKTOP_TIMEOUT_SECONDS
    assert runner_fake.calls[0]["kwargs"]["stdin"] is subprocess.DEVNULL


def test_the_linux_argv_is_notify_send() -> None:
    runner_fake = RecordingRunner()

    result = osplatform.desktop_notify(
        "The report is ready", "Project: svc", platform="linux", runner=runner_fake,
        which=lambda name: "/usr/bin/notify-send",
    )

    assert result["status"] == "sent"
    argv = runner_fake.calls[0]["argv"]
    # `--` ends option parsing before the text, so a title or a body that starts with `-` is never a flag.
    assert argv == [
        "/usr/bin/notify-send", "--app-name", "AGI Maestro", "--", "The report is ready", "Project: svc"
    ]
    assert runner_fake.calls[0]["kwargs"]["shell"] is False


def test_the_macos_argv_passes_the_text_as_argv() -> None:
    runner_fake = RecordingRunner()

    result = osplatform.desktop_notify("The report is ready", "Project: svc", platform="macos", runner=runner_fake)

    assert result["status"] == "sent"
    argv = runner_fake.calls[0]["argv"]
    assert argv[0] == "osascript"
    assert argv[1] == "-e"
    assert "on run argv" in argv[2]
    # The text is argv, never AppleScript source: the script itself does not contain it.
    assert "The report is ready" not in argv[2]
    # `--` ends `osascript`'s own option parsing, so `-e` as a body cannot become another `-e` script.
    assert argv[3] == "--"
    assert argv[-2] == "Project: svc"
    assert argv[-1] == "The report is ready"
    assert runner_fake.calls[0]["kwargs"]["shell"] is False


def test_a_title_with_a_quote_a_newline_and_a_unicode_apostrophe_is_quoted() -> None:
    title = "it's line1\nline2 don\u2019t"
    runner_fake = RecordingRunner()

    osplatform.desktop_notify(title, "body", platform="windows", runner=runner_fake)

    script = runner_fake.calls[0]["argv"][-1]
    # PowerShell 5.1 treats the typographic apostrophe as a delimiter too, so both double.
    assert "it''s" in script
    assert "don\u2019\u2019t" in script
    # The newline is a control character: it is stripped before the literal is built, so it cannot end the string.
    assert "line1 line2" in script
    assert "line1\nline2" not in script
    assert script.count("'") % 2 == 0


def test_the_macos_and_linux_channels_carry_the_title_verbatim() -> None:
    title = "it's line1\nline2 don\u2019t"
    mac = RecordingRunner()
    linux = RecordingRunner()

    osplatform.desktop_notify(title, "body", platform="macos", runner=mac)
    osplatform.desktop_notify(title, "body", platform="linux", runner=linux,
                              which=lambda name: "/usr/bin/notify-send")

    # The newline is a control character: it is stripped, and the rest of the text is carried verbatim.
    assert mac.calls[0]["argv"][-1] == "it's line1 line2 don\u2019t"
    assert linux.calls[0]["argv"][4] == "it's line1 line2 don\u2019t"


def test_a_missing_notify_send_is_skipped() -> None:
    runner_fake = RecordingRunner()

    result = osplatform.desktop_notify("t", "b", platform="linux", runner=runner_fake, which=lambda name: None)

    assert result["status"] == "skipped"
    assert "notify-send" in result["reason"]
    assert runner_fake.calls == []


def test_a_failing_desktop_command_is_failed_with_its_reason() -> None:
    runner_fake = RecordingRunner(returncode=1, stderr="no notification daemon")

    result = osplatform.desktop_notify("t", "b", platform="linux", runner=runner_fake,
                                       which=lambda name: "/usr/bin/notify-send")

    assert result["status"] == "failed"
    assert "no notification daemon" in result["reason"]


def test_a_desktop_command_that_cannot_start_is_failed() -> None:
    def explode(argv: list[str], **kwargs: Any) -> FakeCompleted:
        raise OSError("no such program")

    result = osplatform.desktop_notify("t", "b", platform="macos", runner=explode)

    assert result["status"] == "failed"
    assert "OSError" in result["reason"]


# --- the webhook's body ----------------------------------------------------------------------------------------------

def test_the_generic_body_carries_only_the_seven_fields() -> None:
    body, headers = notifications.webhook_body(_document(), "generic")

    payload = json.loads(body.decode("utf-8"))
    assert set(payload) == {"event", "severity", "project", "title", "ids", "link", "at"}
    assert payload["event"] == "REPORT_READY"
    assert payload["severity"] == "info"
    assert payload["project"] == "svc"
    assert payload["ids"] == {"run_id": "RUN-1"}
    assert payload["link"] == "reports/RUN-1"
    assert payload["at"] == "2030-01-01 03:00:00"
    assert headers["Content-Type"] == "application/json"


def test_the_ntfy_body_is_plain_text_with_the_title_and_priority_headers() -> None:
    body, headers = notifications.webhook_body(_document(severity="error"), "ntfy")

    assert headers["Title"] == "The report for svc is ready for review"
    assert headers["Priority"] == "5"
    assert headers["Content-Type"].startswith("text/plain")
    text = body.decode("utf-8")
    assert text.splitlines()[0] == "The report for svc is ready for review"
    assert "project: svc" in text
    assert "run_id=RUN-1" in text


def test_the_ntfy_title_header_is_rfc_2047_when_it_is_not_ascii() -> None:
    body, headers = notifications.webhook_body(_document(title="don\u2019t panic"), "ntfy")

    assert headers["Title"].startswith("=?UTF-8?B?")
    assert "don\u2019t panic" in body.decode("utf-8")


def test_the_discord_body_is_content_only() -> None:
    body, headers = notifications.webhook_body(_document(), "discord")

    payload = json.loads(body.decode("utf-8"))
    assert set(payload) == {"content"}
    assert "The report for svc is ready for review" in payload["content"]
    assert headers["Content-Type"] == "application/json"


def test_the_body_is_capped_at_two_kilobytes() -> None:
    document = _document(title="x" * 5000, link="https://example.com/" + "y" * 5000)

    for fmt in notifications.WEBHOOK_FORMATS:
        body, _headers = notifications.webhook_body(document, fmt)
        assert len(body) <= notifications.WEBHOOK_BODY_LIMIT


# --- the webhook's checks --------------------------------------------------------------------------------------------

def test_http_is_refused() -> None:
    opener = FakeOpener()

    result = notifications.send_webhook("http://example.com/hook", document=_document(), opener=opener,
                                        resolver=_resolver(PUBLIC))

    assert result["status"] == "failed"
    assert "https" in result["reason"]
    assert opener.requests == []


def test_userinfo_is_refused() -> None:
    opener = FakeOpener()

    result = notifications.send_webhook("https://user:pass@example.com/hook", document=_document(), opener=opener,
                                        resolver=_resolver(PUBLIC))

    assert result["status"] == "failed"
    assert "user name" in result["reason"]
    assert opener.requests == []


@pytest.mark.parametrize("address", ["127.0.0.1", "169.254.10.20", "10.1.2.3", "192.168.1.5", "::1", "fe80::1"])
def test_a_local_address_is_refused(address: str) -> None:
    opener = FakeOpener()

    result = notifications.send_webhook("https://example.com/hook", document=_document(), opener=opener,
                                        resolver=_resolver(address))

    assert result["status"] == "failed"
    assert "not global" in result["reason"]
    assert opener.requests == []


def test_one_local_address_among_public_ones_is_refused() -> None:
    opener = FakeOpener()

    result = notifications.send_webhook("https://example.com/hook", document=_document(), opener=opener,
                                        resolver=_resolver(PUBLIC, "127.0.0.1"))

    assert result["status"] == "failed"
    assert opener.requests == []


def test_a_public_address_is_sent_with_the_ten_second_timeout() -> None:
    opener = FakeOpener()

    result = notifications.send_webhook("https://example.com/hook", fmt="generic", document=_document(),
                                        opener=opener, resolver=_resolver(PUBLIC))

    assert result["status"] == "sent"
    assert len(opener.requests) == 1
    assert opener.requests[0]["timeout"] == notifications.WEBHOOK_TIMEOUT_SECONDS == 10
    request = opener.requests[0]["request"]
    assert request.get_method() == "POST"
    assert request.full_url == "https://example.com/hook"
    assert json.loads(request.data.decode("utf-8"))["event"] == "REPORT_READY"


def test_a_redirect_is_not_followed() -> None:
    opener = FakeOpener(error=urllib.error.HTTPError("https://example.com/hook", 302, "Found", {}, None))

    result = notifications.send_webhook("https://example.com/hook", document=_document(), opener=opener,
                                        resolver=_resolver(PUBLIC))

    assert result["status"] == "failed"
    assert "302" in result["reason"]
    assert "redirects are not followed" in result["reason"]


def test_the_real_opener_refuses_to_redirect() -> None:
    handler = notifications._NoRedirect()

    assert handler.redirect_request(None, None, 302, "Found", {}, "https://elsewhere.example") is None


def test_a_timeout_is_a_failure() -> None:
    opener = FakeOpener(error=TimeoutError("timed out"))

    result = notifications.send_webhook("https://example.com/hook", document=_document(), opener=opener,
                                        resolver=_resolver(PUBLIC))

    assert result["status"] == "failed"
    assert "TimeoutError" in result["reason"]


def test_a_host_that_does_not_resolve_is_a_failure() -> None:
    def broken(host: str, port: int, **kwargs: Any) -> list[tuple[Any, ...]]:
        raise socket.gaierror("no such host")

    result = notifications.send_webhook("https://example.com/hook", document=_document(), opener=FakeOpener(),
                                        resolver=broken)

    assert result["status"] == "failed"
    assert "did not resolve" in result["reason"]


def test_a_non_2xx_answer_is_a_failure() -> None:
    opener = FakeOpener(status=500)

    result = notifications.send_webhook("https://example.com/hook", document=_document(), opener=opener,
                                        resolver=_resolver(PUBLIC))

    assert result["status"] == "failed"
    assert "500" in result["reason"]


# --- the retries and the backoff -------------------------------------------------------------------------------------

def test_the_retries_and_the_backoff_then_failed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    secret = _secret_file(tmp_path, monkeypatch)
    notifications.write_webhook("https://example.com/hook", "generic", path=secret)
    notifications.notify(
        db, event="JOB_FAILED", project_key="svc", severity="error", title="The audit job failed",
        ids={"job_id": "JOB-1"}, link=None,
        config={"notifications": {"desktop": False, "webhook": True}}, now=BASE,
    )
    settings = notifications.NotificationSettings(desktop=False, webhook=True)
    failing = _webhook("failed", "the webhook request failed (URLError)")

    expected_backoff = (60, 300, 1800)
    at = BASE
    for attempt, seconds in enumerate(expected_backoff, start=1):
        row = notifications.pending_rows(db, now=at)[0]
        document, retry_at = notifications.deliver_row(db, row, settings=settings, webhook=failing, now=at)
        assert document["attempts"] == attempt
        assert document["channels"]["webhook"]["state"] == "pending"
        assert retry_at == _stamp(at + timedelta(seconds=seconds))
        # The backoff is the row's own: it is written to `next_attempt_at`, and the row is not due before it.
        assert document["next_attempt_at"] == retry_at
        assert notifications.pending_rows(db, now=at) == []
        assert len(notifications.pending_rows(db, now=at + timedelta(seconds=seconds))) == 1
        at = at + timedelta(seconds=seconds)

    row = notifications.pending_rows(db, now=at)[0]
    document, retry_at = notifications.deliver_row(db, row, settings=settings, webhook=failing, now=at)
    assert document["attempts"] == 4
    assert document["channels"]["webhook"]["state"] == "failed"
    assert "after 4 attempts" in document["channels"]["webhook"]["reason"]
    assert retry_at is None
    assert document["next_attempt_at"] is None
    assert notifications.pending_rows(db, now=at) == []


def test_a_row_that_is_due_now_is_never_parked_behind_an_older_rows_backoff(tmp_path: Path) -> None:
    """ADR 0015 §6: SQLite's ``MIN`` ignores ``NULL``, so the due-now count decides, not the smallest stamp.

    Row 1 spent its two-failure backoff and waits 30 minutes; Row 2 arrives afterwards with no ``next_attempt_at`` at
    all, so it is due now. Reading only the smallest stamp would park the ``notify`` job until Row 1's retry and
    strand Row 2 for half an hour.
    """
    db = _db(tmp_path)
    backoff = _stamp(BASE + timedelta(minutes=30))
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO notification_outbox(
                   project_key, event_type, payload, status, severity, event, channels_json, attempts,
                   next_attempt_at, created_at)
               VALUES('svc', 'REPORT_READY', ?, 'PENDING', 'info', 'REPORT_READY', ?, 2, ?, ?)""",
            (
                json.dumps({"title": "first"}),
                json.dumps({"webhook": {"state": "pending", "reason": "the host did not resolve"}}),
                backoff,
                _stamp(BASE),
            ),
        )
        conn.commit()

    assert notifications.pending_schedule(db) == (True, backoff)

    # A second row that is due now: it must answer "nothing to park on", whatever the older row's backoff is.
    with connect(db) as conn:
        conn.execute(
            """INSERT INTO notification_outbox(
                   project_key, event_type, payload, status, severity, event, channels_json, attempts,
                   next_attempt_at, created_at)
               VALUES('svc', 'REPORT_READY', ?, 'PENDING', 'info', 'REPORT_READY', ?, 0, NULL, ?)""",
            (
                json.dumps({"title": "second"}),
                json.dumps({"desktop": {"state": "pending"}}),
                _stamp(BASE + timedelta(minutes=1)),
            ),
        )
        conn.commit()

    assert notifications.pending_schedule(db) == (True, None)


def test_a_sent_channel_is_not_sent_again(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    secret = _secret_file(tmp_path, monkeypatch)
    notifications.write_webhook("https://example.com/hook", "generic", path=secret)
    notifications.notify(
        db, event="REPORT_READY", project_key="svc", severity="info", title="a", ids={"run_id": "RUN-1"},
        link=None, config={"notifications": {"desktop": True, "webhook": True}}, now=BASE,
    )
    settings = notifications.NotificationSettings(desktop=True, webhook=True)
    desktop = _desktop("sent")
    webhook = _webhook("sent")

    row = notifications.pending_rows(db)[0]
    document, retry_at = notifications.deliver_row(db, row, settings=settings, desktop=desktop, webhook=webhook,
                                                   now=BASE)

    assert document["channels"]["desktop"]["state"] == "sent"
    assert document["channels"]["webhook"]["state"] == "sent"
    assert retry_at is None
    assert len(desktop.calls) == 1 and len(webhook.calls) == 1
    assert notifications.pending_rows(db) == []


def test_a_missing_webhook_is_skipped_not_failed(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _secret_file(tmp_path, monkeypatch)  # the path exists, the file does not
    notifications.notify(
        db, event="REPORT_READY", project_key="svc", severity="info", title="a", ids={"run_id": "RUN-1"},
        link=None, config={"notifications": {"desktop": False, "webhook": True}}, now=BASE,
    )

    row = notifications.pending_rows(db)[0]
    document, retry_at = notifications.deliver_row(
        db, row, settings=notifications.NotificationSettings(desktop=False, webhook=True), now=BASE
    )

    assert document["channels"]["webhook"]["state"] == "skipped"
    assert "no webhook is set" in document["channels"]["webhook"]["reason"]
    assert retry_at is None


def test_the_url_never_appears_in_last_error_or_a_log(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    secret = _secret_file(tmp_path, monkeypatch)
    notifications.write_webhook(DISCORD_URL, "generic", path=secret)
    notifications.notify(
        db, event="JOB_FAILED", project_key="svc", severity="error", title="The audit job failed",
        ids={"job_id": "JOB-1"}, link=None,
        config={"notifications": {"desktop": False, "webhook": True}}, now=BASE,
    )
    opener = FakeOpener(error=urllib.error.URLError(f"cannot reach {DISCORD_URL}"))

    row = notifications.pending_rows(db)[0]
    document, _retry_at = notifications.deliver_row(
        db, row, settings=notifications.NotificationSettings(desktop=False, webhook=True),
        webhook=lambda url, **kwargs: notifications.send_webhook(
            url, opener=opener, resolver=_resolver(PUBLIC), **kwargs
        ),
        now=BASE,
    )

    assert document["last_error"]
    assert DISCORD_URL not in document["last_error"]
    assert DISCORD_URL not in json.dumps(document)
    # The redaction patterns catch the Discord and Slack paths and a query token wherever they could appear.
    assert DISCORD_URL not in redaction.redact_text(f"the webhook {DISCORD_URL} failed")
    assert SLACK_URL not in redaction.redact_text(f"the webhook {SLACK_URL} failed")
    assert "https://example.com/hook?token=abcdef" not in redaction.redact_text(
        "https://example.com/hook?token=abcdef"
    )
    # ... and the Engine's own log scrubs it too.
    log = runner.EngineLog(tmp_path, lambda: BASE)
    log.write("NOTIFY_FAILED", error=f"the webhook {DISCORD_URL} failed")
    assert DISCORD_URL not in log.path().read_text(encoding="utf-8")


# --- the secret file -------------------------------------------------------------------------------------------------

def test_the_secret_file_is_written_restricted(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret = _secret_file(tmp_path, monkeypatch)
    restricted: list[Path] = []
    monkeypatch.setattr(osplatform, "restrict_to_user", lambda path: restricted.append(Path(path)) or True)

    document = notifications.write_webhook(DISCORD_URL, "ntfy", path=secret)

    assert secret.is_file()
    # The temporary file is restricted before the address is written, then renamed into place.
    assert len(restricted) == 1
    assert restricted[0].parent == secret.parent
    assert restricted[0].name.startswith("secrets.toml.") and restricted[0].name.endswith(".tmp")
    assert document["restricted"] is True
    assert document["format"] == "ntfy"
    text = secret.read_text(encoding="utf-8")
    assert DISCORD_URL in text
    assert 'webhook_format = "ntfy"' in text
    assert notifications.read_webhook(path=secret) == {"url": DISCORD_URL, "format": "ntfy"}


def test_an_http_address_is_refused_when_set(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret = _secret_file(tmp_path, monkeypatch)

    with pytest.raises(ValueError):
        notifications.write_webhook("http://example.com/hook", path=secret)
    with pytest.raises(ValueError):
        notifications.write_webhook("https://user:pass@example.com/hook", path=secret)

    assert not secret.exists()


def test_show_masks_the_url(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret = _secret_file(tmp_path, monkeypatch)
    notifications.write_webhook(DISCORD_URL, "generic", path=secret)

    masked = notifications.mask_url(DISCORD_URL)

    assert masked == "https://discord.com/...ABCD"
    assert masked.startswith("https://discord.com/")
    assert masked.endswith(DISCORD_URL[-4:])
    assert "abcdefghijklmnopqrstuvwxyz" not in masked


def test_remove_deletes_the_file(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    secret = _secret_file(tmp_path, monkeypatch)
    notifications.write_webhook(DISCORD_URL, path=secret)

    assert notifications.remove_webhook(path=secret) is True
    assert not secret.exists()
    assert notifications.remove_webhook(path=secret) is False
    assert notifications.read_webhook(path=secret) is None


def test_the_secret_is_set_only_through_the_tty_with_getpass(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                             capsys: pytest.CaptureFixture[str]) -> None:
    db = _db(tmp_path)
    secret = _secret_file(tmp_path, monkeypatch)
    _cli(tmp_path, monkeypatch, ["notify", "webhook", "set", "--format", "ntfy", "--json"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(builtins, "input", lambda: "set webhook")
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": DISCORD_URL)

    cli.main()

    assert secret.is_file()
    assert notifications.read_webhook(path=secret) == {"url": DISCORD_URL, "format": "ntfy"}
    out = capsys.readouterr().out
    assert DISCORD_URL not in out
    assert "discord.com" in out


def test_the_secret_is_refused_under_the_advisor_role(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _db(tmp_path)
    secret = _secret_file(tmp_path, monkeypatch)
    _cli(tmp_path, monkeypatch, ["notify", "webhook", "set"])
    monkeypatch.setenv("AGI_MAESTRO_ROLE", "advisor")
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(builtins, "input", lambda: pytest.fail("the advisor must never confirm"))
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": pytest.fail("the advisor must never type a secret"))

    with pytest.raises(cli_exit.NeedsHuman) as raised:
        cli.main()

    assert raised.value.code == 3
    assert not secret.exists()


def test_the_secret_is_refused_without_a_terminal(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _db(tmp_path)
    secret = _secret_file(tmp_path, monkeypatch)
    _cli(tmp_path, monkeypatch, ["notify", "webhook", "set"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: False, raising=False)
    monkeypatch.setattr(getpass, "getpass", lambda prompt="": pytest.fail("no terminal, no secret"))

    with pytest.raises(cli_exit.NeedsHuman) as raised:
        cli.main()

    assert raised.value.code == 3
    assert not secret.exists()


def test_remove_is_human_only(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _db(tmp_path)
    secret = _secret_file(tmp_path, monkeypatch)
    notifications.write_webhook(DISCORD_URL, path=secret)
    _cli(tmp_path, monkeypatch, ["notify", "webhook", "remove"])
    monkeypatch.setattr(sys.stdin, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(sys.stdout, "isatty", lambda: True, raising=False)
    monkeypatch.setattr(builtins, "input", lambda: "remove webhook")

    cli.main()

    assert not secret.exists()


def test_show_prints_the_masked_address(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                        capsys: pytest.CaptureFixture[str]) -> None:
    _db(tmp_path)
    secret = _secret_file(tmp_path, monkeypatch)
    notifications.write_webhook(DISCORD_URL, "generic", path=secret)
    _cli(tmp_path, monkeypatch, ["notify", "webhook", "show", "--json"])

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["webhook"] is True
    assert document["masked"] == "https://discord.com/...ABCD"
    assert document["format"] == "generic"
    assert DISCORD_URL not in json.dumps(document)


# --- the CLI's list and test -----------------------------------------------------------------------------------------

def test_notify_list_shows_the_rows_and_their_channel_states(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                             capsys: pytest.CaptureFixture[str]) -> None:
    db = _db(tmp_path)
    _secret_file(tmp_path, monkeypatch)
    notifications.notify(db, event="REPORT_READY", project_key="svc", severity="info",
                         title="The report for svc is ready for review", ids={"run_id": "RUN-1"}, link=None,
                         config={"notifications": {"events": ["REPORT_READY"]}}, now=BASE)
    _cli(tmp_path, monkeypatch, ["notify", "list", "--json"])

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["count"] == 1
    row = document["notifications"][0]
    assert row["event"] == "REPORT_READY"
    assert row["severity"] == "info"
    assert row["channels"]["desktop"]["state"] == "pending"


def test_notify_test_uses_the_same_desktop_path(tmp_path: Path, monkeypatch: pytest.MonkeyPatch,
                                                capsys: pytest.CaptureFixture[str]) -> None:
    _db(tmp_path)
    _secret_file(tmp_path, monkeypatch)
    calls = _desktop("sent")
    monkeypatch.setattr(osplatform, "desktop_notify", calls)
    _cli(tmp_path, monkeypatch, ["notify", "test", "--channel", "desktop", "--json"])

    cli.main()

    document = json.loads(capsys.readouterr().out)
    assert document["channels"][0]["channel"] == "desktop"
    assert document["channels"][0]["status"] == "sent"
    assert calls.calls[0]["title"] == "AGI Maestro test notification"


def test_notify_test_with_no_enabled_channel_is_an_error(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    _db(tmp_path)
    config = _secret_file(tmp_path, monkeypatch).parent / "config.toml"
    config.parent.mkdir(parents=True, exist_ok=True)
    config.write_text("[notifications]\ndesktop = false\nwebhook = false\n", encoding="utf-8")
    _cli(tmp_path, monkeypatch, ["notify", "test"])

    with pytest.raises(cli_exit.CliExit):
        cli.main()


# --- the integration: a failed job, its row, and the notify job ------------------------------------------------------

def test_a_failed_job_writes_a_row_and_the_notify_job_delivers_it(tmp_path: Path,
                                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _secret_file(tmp_path, monkeypatch)
    job = jobs.enqueue(db, "audit", project_key="svc", payload={"project_key": "svc"})
    claimed = jobs.claim(db, "engine-test")
    assert claimed is not None and claimed["job_id"] == job["job_id"]

    failed = jobs.fail(db, job["job_id"], "the pipeline failed", retry=False)

    assert failed is not None and failed["state"] == jobs.FAILED
    rows = notifications.recent_rows(db)
    assert len(rows) == 1
    assert rows[0]["event"] == "JOB_FAILED"
    assert rows[0]["severity"] == "error"
    assert rows[0]["title"] == "The audit job failed"
    assert rows[0]["ids"] == {"job_id": job["job_id"]}
    assert rows[0]["channels"]["desktop"]["state"] == "pending"

    queued = jobs.list_jobs(db, kind="notify")
    assert len(queued) == 1
    desktop = _desktop("sent")
    webhook = _webhook("sent")
    ctx = kinds.JobContext(job=queued[0], db_path=db, app_home=tmp_path)

    result = notify_kind.notify_handler(ctx, desktop=desktop, webhook=webhook)

    assert result.outcome == kinds.OUTCOME_SUCCEEDED
    assert result.result["delivered"] == 1
    delivered = notifications.recent_rows(db)[0]
    assert delivered["channels"]["desktop"]["state"] == "sent"
    assert delivered["channels"]["webhook"]["state"] == "skipped"
    assert delivered["attempts"] == 1
    assert len(desktop.calls) == 1
    assert "svc" in desktop.calls[0]["body"]


def test_a_retry_is_not_a_job_failure_event(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "audit", project_key="svc", payload={})
    jobs.claim(db, "engine-test")

    jobs.fail(db, job["job_id"], "a crash", retry=True)

    assert notifications.recent_rows(db) == []


def test_a_job_that_needs_attention_writes_a_row(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "audit", project_key="svc", payload={})
    jobs.claim(db, "engine-test")

    jobs.needs_attention(db, job["job_id"], "the quota is still exhausted", "agimaestro jobs show JOB-1")

    rows = notifications.recent_rows(db)
    assert len(rows) == 1
    assert rows[0]["event"] == "JOB_NEEDS_ATTENTION"
    assert rows[0]["severity"] == "warning"
    assert rows[0]["title"] == "The audit job needs attention"


def test_the_notify_job_parks_at_the_earliest_retry(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    secret = _secret_file(tmp_path, monkeypatch)
    notifications.write_webhook("https://example.com/hook", "generic", path=secret)
    notifications.notify(db, event="JOB_FAILED", project_key="svc", severity="error", title="a",
                         ids={"job_id": "JOB-1"}, link=None,
                         config={"notifications": {"desktop": False, "webhook": True}}, now=BASE)
    job = jobs.enqueue(db, "notify", dedupe_key="notify")
    ctx = kinds.JobContext(job=job, db_path=db, app_home=tmp_path)

    result = notify_kind.notify_handler(
        ctx,
        webhook=_webhook("failed", "the webhook request failed"),
        settings=notifications.NotificationSettings(desktop=False, webhook=True),
    )

    assert result.outcome == kinds.OUTCOME_WAITING
    assert result.not_before is not None
    # The park is the row's own backoff, measured from the real clock the handler uses.
    assert jobs.parse_timestamp(result.not_before) > jobs.utcnow()


# --- the owner's language (ADR 0008, ADR 0022 §5) ---------------------------------------------------------------------

def test_the_catalogue_carries_the_same_events_in_every_language() -> None:
    """One key set per language, as the tray's catalogue and the GUI's JSON files have: a gap is a missing sentence."""
    from agi_maestro import notification_text

    assert notification_text.LANGUAGES == ("en", "tr")
    english = set(notification_text.TITLES["en"])
    assert english == set(notifications.EVENTS) | {"TEST"}
    for language in notification_text.LANGUAGES:
        assert set(notification_text.TITLES[language]) == english, language
    assert set(notification_text.PROJECT_LINE) == set(notification_text.LANGUAGES)
    assert set(notification_text.TEST_BODY) == set(notification_text.LANGUAGES)


def test_the_language_is_the_gui_choice_then_the_system_one_then_english() -> None:
    """The order the tray icon documents, driven through its own seams so the test never reads this machine."""
    from agi_maestro import notification_text

    assert notification_text.language("tr", 0x0409) == "tr"      # the stored choice wins over the system
    assert notification_text.language("tr-TR", None) == "tr"
    assert notification_text.language(None, 0x0409) == "en"      # English (United States)
    assert notification_text.language(None, 0x041F) == "tr"      # Turkish (Turkey)
    assert notification_text.language(None, None) == "en"
    assert notification_text.language("de", 0x041F) == "tr"      # a language the program does not carry falls through


def test_a_turkish_owner_gets_the_toast_and_the_webhook_in_turkish(tmp_path: Path,
                                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    """The two channels that speak to the owner write in his language; the stored row keeps the English sentence."""
    db = _db(tmp_path)
    secret = _secret_file(tmp_path, monkeypatch)
    notifications.write_webhook("https://example.com/hook", "generic", path=secret)
    notifications.notify(
        db, event="REPORT_READY", project_key="svc", severity="info",
        title="The report for svc is ready for review", ids={"run_id": "RUN-1"}, link="reports/RUN-1",
        config={"notifications": {"desktop": True, "webhook": True}}, now=BASE,
    )
    settings = notifications.NotificationSettings(desktop=True, webhook=True)
    desktop = _desktop("sent")
    webhook = _webhook("sent")

    document, _retry_at = notifications.deliver_row(
        db, notifications.pending_rows(db)[0], settings=settings, desktop=desktop, webhook=webhook, now=BASE,
        language="tr",
    )

    assert desktop.calls == [{
        "title": "svc için rapor incelemeye hazır",
        "body": "Proje: svc | run_id=RUN-1 | reports/RUN-1",
    }]
    assert webhook.calls[0]["document"]["title"] == "svc için rapor incelemeye hazır"
    # The row itself keeps the program's English sentence: the API, the MCP tool and `notify list` answer that one.
    assert document["title"] == "The report for svc is ready for review"
    assert notifications.recent_rows(db)[0]["title"] == "The report for svc is ready for review"


def test_an_english_owner_keeps_the_stored_sentence_and_a_missing_key_falls_back_to_it(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    """English is the language the program writes the row in, and an event with no catalogue row still reaches him."""
    db = _db(tmp_path)
    _secret_file(tmp_path, monkeypatch)
    notifications.notify(
        db, event="JOB_FAILED", project_key="svc", severity="error", title="The audit job failed",
        ids={"job_id": "JOB-1"}, link=None, config={"notifications": {"desktop": True}}, now=BASE,
    )
    desktop = _desktop("sent")
    settings = notifications.NotificationSettings(desktop=True, webhook=False)

    notifications.deliver_row(db, notifications.pending_rows(db)[0], settings=settings, desktop=desktop, now=BASE,
                              language="en")
    assert desktop.calls[0]["title"] == "The audit job failed"

    # The row's own sentence is the fallback of the catalogue: an event it does not know is never lost.
    from agi_maestro import notification_text

    assert notification_text.title("A_NEW_EVENT", {"project": "svc"}, language="tr",
                                   fallback="The stored sentence") == "The stored sentence"


def test_a_test_notification_is_written_in_the_owners_language() -> None:
    """`notify test` goes through the same texts: it is the owner's one way to see what a channel will say."""
    desktop = _desktop("sent")

    result = notifications.send_test("desktop", desktop=desktop, language="tr")

    assert result["status"] == "sent"
    assert desktop.calls == [{
        "title": "AGI Maestro deneme bildirimi",
        "body": "Bu, AGI Maestro'dan gelen bir deneme bildirimidir.",
    }]
    assert notifications.send_test("desktop", desktop=_desktop("sent"), language="en")["status"] == "sent"


# --- MCP and the API -------------------------------------------------------------------------------------------------

def test_the_mcp_status_shows_the_rows_and_never_the_secret(tmp_path: Path,
                                                            monkeypatch: pytest.MonkeyPatch) -> None:
    from agi_maestro.mcp_server import AuditorMCPDispatcher

    db = _db(tmp_path)
    secret = _secret_file(tmp_path, monkeypatch)
    notifications.write_webhook(DISCORD_URL, "generic", path=secret)
    notifications.notify(db, event="REPORT_READY", project_key="svc", severity="info",
                         title="The report for svc is ready for review", ids={"run_id": "RUN-1"},
                         link="reports/RUN-1", config={"notifications": {"events": ["REPORT_READY"]}}, now=BASE)
    dispatcher = AuditorMCPDispatcher(db_path=db, app_home=tmp_path)

    document = dispatcher.call_tool("agimaestro_get_status", {})

    assert document["notifications"][0]["event"] == "REPORT_READY"
    assert document["notifications"][0]["channels"]["desktop"]["state"] == "pending"
    assert DISCORD_URL not in json.dumps(document)
    assert "discord.com" not in json.dumps(document)


def test_the_api_notifications_show_the_rows_and_never_the_secret(tmp_path: Path,
                                                                  monkeypatch: pytest.MonkeyPatch) -> None:
    from agi_maestro.engine import api

    db = _db(tmp_path)
    secret = _secret_file(tmp_path, monkeypatch)
    notifications.write_webhook(DISCORD_URL, "generic", path=secret)
    notifications.notify(db, event="PR_MERGED", project_key="svc", severity="info",
                         title="The pull request for svc was merged", ids={"exec_id": "EXEC-1"},
                         link="https://github.com/o/r/pull/7",
                         config={"notifications": {"events": ["PR_MERGED"]}}, now=BASE)

    class Stub:
        db_path = db

    document = api.EngineApi.notifications_document(Stub())

    assert document["count"] == 1
    assert document["notifications"][0]["event"] == "PR_MERGED"
    assert document["notifications"][0]["link"] == "https://github.com/o/r/pull/7"
    assert DISCORD_URL not in json.dumps(document)


def test_no_mcp_tool_reads_or_sets_the_webhook() -> None:
    from agi_maestro.mcp_server import TOOL_DEFINITIONS

    for tool in TOOL_DEFINITIONS:
        text = json.dumps(tool).lower()
        assert "webhook" not in text
        assert "secrets.toml" not in text


def test_the_api_names_the_webhook_by_its_origin_only() -> None:
    """The one webhook read (ADR 0019 §2.4) answers the scheme and host: never the address, its file or its path."""
    source = Path(notifications.__file__).resolve().parent / "engine" / "api.py"
    text = source.read_text(encoding="utf-8")

    assert "webhook_url" not in text
    assert "secrets.toml" not in text
    assert "webhook_secret_path" not in text
    # The address is read in exactly one place, and only its origin leaves it.
    assert text.count("read_webhook(") == 1
    assert "notifications.webhook_origin(" in text


# --- the security review's fixes -------------------------------------------------------------------------------------
#
# One test per finding: the webhook dials the address it checked, it never uses a proxy, the desktop text can never be
# an option, each row backs off on its own, a non-global address is refused, an HTTP exception is a failure with no
# address in it, the dedupe is per project and immediate, the body is always valid JSON within the cap, and the report
# is on disk before REPORT_READY fires.

def test_the_webhook_connection_dials_the_checked_address_and_keeps_the_host_name(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    dialled: list[tuple[str, int]] = []
    context = RecordingTLSContext()

    def fake_create_connection(address: tuple[str, int], timeout: float | None = None, **kwargs: Any) -> FakeSocket:
        dialled.append((str(address[0]), int(address[1])))
        return FakeSocket()

    monkeypatch.setattr(notifications.socket, "create_connection", fake_create_connection)
    connection = notifications._PinnedHTTPSConnection("example.com", address=PUBLIC, port=443, context=context)

    connection.connect()

    # The socket goes to the address the check approved, and TLS still names the host: SNI and the certificate check.
    assert dialled == [(PUBLIC, 443)]
    assert context.server_names == ["example.com"]
    assert connection.host == "example.com"


def test_the_https_handler_builds_a_pinned_connection() -> None:
    handler = notifications._PinnedHTTPSHandler(PUBLIC)

    connection = handler._connection("example.com", timeout=10, context=RecordingTLSContext())

    assert isinstance(connection, notifications._PinnedHTTPSConnection)
    assert connection._address == PUBLIC
    assert connection.host == "example.com"
    assert connection.port == 443


def test_send_webhook_dials_the_address_it_checked_and_names_the_host(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    seen: list[str] = []
    opener = FakeOpener()

    def fake_opener(address: str) -> Any:
        seen.append(address)
        return opener

    monkeypatch.setattr(notifications, "_opener", fake_opener)

    result = notifications.send_webhook("https://example.com/hook", document=_document(), resolver=_resolver(PUBLIC))

    assert result["status"] == "sent"
    # One lookup, one address: the opener is built for the address the check approved, never for the name again.
    assert seen == [PUBLIC]
    request = opener.requests[0]["request"]
    assert dict(request.header_items()).get("Host") == "example.com"
    assert request.full_url == "https://example.com/hook"


def test_the_opener_disables_proxies_and_pins_the_address(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("HTTPS_PROXY", "http://proxy.invalid:3128")
    monkeypatch.setenv("ALL_PROXY", "http://proxy.invalid:3128")
    seen: list[Any] = []
    real_build = urllib.request.build_opener

    def recording(*handlers: Any) -> Any:
        seen.extend(handlers)
        return real_build(*handlers)

    monkeypatch.setattr(notifications.urllib.request, "build_opener", recording)

    opener = notifications._opener(PUBLIC)

    # `ProxyHandler({})`: no proxy from the environment, the system settings or anywhere else.
    proxies = [handler for handler in seen if isinstance(handler, urllib.request.ProxyHandler)]
    assert len(proxies) == 1
    assert proxies[0].proxies == {}
    # ... and no handler in the chain can route the request through one.
    assert not any(hasattr(handler, "proxy_open") for handler in opener.handlers)
    pinned = [handler for handler in seen if isinstance(handler, notifications._PinnedHTTPSHandler)]
    assert len(pinned) == 1 and pinned[0]._address == PUBLIC
    # The default HTTPS handler, which would resolve the name again, is not in the chain.
    assert not any(type(handler) is urllib.request.HTTPSHandler for handler in opener.handlers)


def test_a_control_character_and_a_leading_dash_are_stripped_from_a_notification_text() -> None:
    # A control character becomes a space, so removing it never joins two words.
    assert osplatform.notification_text("a\x1b[31mb\nc") == "a [31mb c"
    assert osplatform.notification_text("-e") == " -e"
    assert osplatform.notification_text("  -e  ") == " -e"
    assert osplatform.notification_text("plain") == "plain"


def test_the_linux_and_macos_argv_end_option_parsing_before_the_text() -> None:
    mac = RecordingRunner()
    linux = RecordingRunner()

    osplatform.desktop_notify("-e", "-body", platform="macos", runner=mac)
    osplatform.desktop_notify("-e", "-body", platform="linux", runner=linux,
                              which=lambda name: "/usr/bin/notify-send")

    mac_argv = mac.calls[0]["argv"]
    assert mac_argv[3] == "--"
    # A leading `-` is prefixed with a space, so even a program that ignores `--` cannot read the text as a flag.
    assert mac_argv[4:] == [" -body", " -e"]
    linux_argv = linux.calls[0]["argv"]
    assert linux_argv[3] == "--"
    assert linux_argv[4:] == [" -e", " -body"]


def test_a_control_character_is_stripped_from_the_title_and_the_body_on_every_platform() -> None:
    linux = RecordingRunner()
    windows = RecordingRunner()

    osplatform.desktop_notify("a\x1b[31mb", "d\x00e", platform="linux", runner=linux,
                              which=lambda name: "/usr/bin/notify-send")
    osplatform.desktop_notify("a\x1b[31mb", "d\x00e", platform="windows", runner=windows)

    assert linux.calls[0]["argv"][4] == "a [31mb"
    assert linux.calls[0]["argv"][5] == "d e"
    script = windows.calls[0]["argv"][-1]
    assert "\x1b" not in script
    assert "\x00" not in script
    assert "a [31mb" in script


def test_the_outbox_has_a_next_attempt_at_column(tmp_path: Path) -> None:
    db = _db(tmp_path)

    with connect(db) as conn:
        columns = {str(row["name"]) for row in conn.execute("PRAGMA table_info(notification_outbox)")}

    assert "next_attempt_at" in columns


def test_pending_rows_returns_only_the_rows_that_are_due(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    secret = _secret_file(tmp_path, monkeypatch)
    notifications.write_webhook("https://example.com/hook", "generic", path=secret)
    settings = notifications.NotificationSettings(desktop=False, webhook=True)
    config = {"notifications": {"desktop": False, "webhook": True}}
    for job in ("JOB-1", "JOB-2"):
        notifications.notify(db, event="JOB_FAILED", project_key="svc", severity="error", title=job,
                             ids={"job_id": job}, link=None, config=config, now=BASE)
    first, second = _rows(db)

    document, retry_at = notifications.deliver_row(
        db, first, settings=settings, webhook=_webhook("failed", "the webhook request failed (URLError)"), now=BASE
    )

    assert retry_at == _stamp(BASE + timedelta(seconds=60))
    assert document["next_attempt_at"] == retry_at
    # The failed row waits for its own backoff; the other row is still due.
    due = notifications.pending_rows(db, now=BASE + timedelta(seconds=30))
    assert [row["notification_id"] for row in due] == [second["notification_id"]]
    # ... and it is due again once its backoff has passed.
    assert len(notifications.pending_rows(db, now=BASE + timedelta(seconds=60))) == 2


def test_a_row_on_a_long_backoff_is_not_retried_when_another_row_is_due(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    secret = _secret_file(tmp_path, monkeypatch)
    notifications.write_webhook("https://example.com/hook", "generic", path=secret)
    settings = notifications.NotificationSettings(desktop=False, webhook=True)
    config = {"notifications": {"desktop": False, "webhook": True}}
    for job in ("JOB-1", "JOB-2"):
        notifications.notify(db, event="JOB_FAILED", project_key="svc", severity="error", title=job,
                             ids={"job_id": job}, link=None, config=config, now=BASE)
    first, second = _rows(db)
    failing = _webhook("failed", "the webhook request failed (URLError)")

    # The first row fails three times: its next attempt is 30 minutes away.
    at = BASE
    for _ in range(3):
        row = next(
            item for item in notifications.pending_rows(db, now=at)
            if item["notification_id"] == first["notification_id"]
        )
        document, retry_at = notifications.deliver_row(db, row, settings=settings, webhook=failing, now=at)
        at = jobs.parse_timestamp(retry_at)
    assert document["attempts"] == 3
    assert retry_at == _stamp(BASE + timedelta(seconds=2160))

    # The second row fails once, at the start: it is due in a minute.
    row = next(
        item for item in notifications.pending_rows(db, now=BASE)
        if item["notification_id"] == second["notification_id"]
    )
    notifications.deliver_row(db, row, settings=settings, webhook=failing, now=BASE)

    due = notifications.pending_rows(db, now=BASE + timedelta(seconds=60))
    assert [item["notification_id"] for item in due] == [second["notification_id"]]
    # The first row was not retried early: its attempts are still three.
    assert next(
        item for item in _rows(db) if item["notification_id"] == first["notification_id"]
    )["attempts"] == 3


def test_a_new_row_pulls_a_parked_notify_job_to_now(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    db = _db(tmp_path)
    _secret_file(tmp_path, monkeypatch)
    config = {"notifications": {"events": ["REPORT_READY"]}}
    notifications.notify(db, event="REPORT_READY", project_key="svc", severity="info", title="a",
                         ids={"run_id": "RUN-1"}, link=None, config=config, now=BASE)
    job = jobs.list_jobs(db, kind="notify")[0]
    parked = jobs.wait(db, job["job_id"], jobs.stamp(jobs.utcnow() + timedelta(minutes=30)), "a channel is waiting")
    assert parked is not None and parked["state"] == jobs.WAITING

    notifications.notify(db, event="REPORT_READY", project_key="svc", severity="info", title="b",
                         ids={"run_id": "RUN-2"}, link=None, config=config, now=BASE)

    pulled = jobs.get_job(db, job["job_id"])
    assert pulled is not None
    assert pulled["state"] == jobs.WAITING
    # The park was pulled to now: the new row does not wait for the other row's backoff.
    assert jobs.parse_timestamp(pulled["not_before"]) <= jobs.utcnow()


def test_the_notify_job_delivers_a_row_that_arrives_while_it_runs(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    _secret_file(tmp_path, monkeypatch)
    config = {"notifications": {"events": ["REPORT_READY"]}}
    notifications.notify(db, event="REPORT_READY", project_key="svc", severity="info", title="first",
                         ids={"run_id": "RUN-1"}, link=None, config=config, now=BASE)
    job = jobs.enqueue(db, "notify", dedupe_key="notify")
    ctx = kinds.JobContext(job=job, db_path=db, app_home=tmp_path)
    calls: list[str] = []

    def desktop(title: str, body: str = "") -> dict[str, Any]:
        calls.append(title)
        if len(calls) == 1:
            # A second event arrives while the job is RUNNING: `enqueue` deduplicates against this very job.
            notifications.notify(db, event="REPORT_READY", project_key="svc", severity="info", title="second",
                                 ids={"run_id": "RUN-2"}, link=None, config=config, now=BASE)
        return {"status": "sent", "reason": None}

    result = notify_kind.notify_handler(ctx, desktop=desktop, settings=notifications.NotificationSettings())

    assert result.outcome == kinds.OUTCOME_SUCCEEDED
    assert result.result["delivered"] == 2
    assert calls == ["first", "second"]
    assert notifications.pending_rows(db) == []


def test_the_notify_job_succeeds_when_no_row_is_pending(tmp_path: Path) -> None:
    db = _db(tmp_path)
    job = jobs.enqueue(db, "notify", dedupe_key="notify")
    ctx = kinds.JobContext(job=job, db_path=db, app_home=tmp_path)

    result = notify_kind.notify_handler(ctx, settings=notifications.NotificationSettings())

    assert result.outcome == kinds.OUTCOME_SUCCEEDED
    assert result.result == {"delivered": 0, "failed": 0, "skipped": 0, "pending": 0}


@pytest.mark.parametrize(
    "address",
    ["100.64.0.1", "100.127.255.254", "::ffff:127.0.0.1", "::ffff:10.0.0.1", "0.0.0.0", "224.0.0.1",
     "255.255.255.255", "::", "ff02::1", "2001:db8::1"],
)
def test_an_address_that_is_not_global_is_forbidden(address: str) -> None:
    assert notifications._forbidden_address(ipaddress.ip_address(address)) is True


@pytest.mark.parametrize("address", [PUBLIC, "2606:2800:220:1:248:1893:25c8:1946"])
def test_a_global_address_is_allowed(address: str) -> None:
    assert notifications._forbidden_address(ipaddress.ip_address(address)) is False


def test_a_cgnat_address_is_refused() -> None:
    opener = FakeOpener()

    result = notifications.send_webhook("https://example.com/hook", document=_document(), opener=opener,
                                        resolver=_resolver("100.64.0.1"))

    assert result["status"] == "failed"
    assert "not global" in result["reason"]
    assert opener.requests == []


def test_an_ipv4_mapped_ipv6_address_is_judged_as_ipv4() -> None:
    opener = FakeOpener()

    result = notifications.send_webhook("https://example.com/hook", document=_document(), opener=opener,
                                        resolver=_resolver("::ffff:127.0.0.1"))

    assert result["status"] == "failed"
    assert opener.requests == []


@pytest.mark.parametrize(
    "error",
    [
        http.client.BadStatusLine("garbage"),
        http.client.IncompleteRead(b"x"),
        http.client.InvalidURL("https://example.com/hook?token=abcdef"),
    ],
)
def test_an_http_exception_is_a_failure_with_only_its_type(error: BaseException) -> None:
    opener = FakeOpener(error=error)

    result = notifications.send_webhook("https://example.com/hook", document=_document(), opener=opener,
                                        resolver=_resolver(PUBLIC))

    assert result["status"] == "failed"
    assert type(error).__name__ in result["reason"]
    assert "example.com" in result["reason"]
    assert "token=abcdef" not in result["reason"]


def test_a_value_error_is_a_failure_with_only_its_type() -> None:
    opener = FakeOpener(error=ValueError("https://example.com/hook?token=abcdef"))

    result = notifications.send_webhook("https://example.com/hook", document=_document(), opener=opener,
                                        resolver=_resolver(PUBLIC))

    assert result["status"] == "failed"
    assert "ValueError" in result["reason"]
    assert "token=abcdef" not in result["reason"]


def test_a_webhook_that_raises_records_only_the_type_and_the_host(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    secret = _secret_file(tmp_path, monkeypatch)
    notifications.write_webhook(DISCORD_URL, "generic", path=secret)
    notifications.notify(db, event="JOB_FAILED", project_key="svc", severity="error", title="a",
                         ids={"job_id": "JOB-1"}, link=None,
                         config={"notifications": {"desktop": False, "webhook": True}}, now=BASE)

    def explode(url: str, **kwargs: Any) -> dict[str, Any]:
        raise http.client.InvalidURL(f"cannot reach {url}")

    row = notifications.pending_rows(db)[0]
    document, _retry_at = notifications.deliver_row(
        db, row, settings=notifications.NotificationSettings(desktop=False, webhook=True), webhook=explode, now=BASE
    )

    assert document["channels"]["webhook"]["state"] == "pending"
    assert "InvalidURL" in document["last_error"]
    assert "discord.com" in document["last_error"]
    assert DISCORD_URL not in json.dumps(document)


def test_two_projects_with_the_same_event_and_ids_are_two_rows(tmp_path: Path) -> None:
    db = _db(tmp_path)
    config = {"notifications": {"events": ["TOOL_IMAGE_MISSING"]}}

    first = notifications.notify(db, event="TOOL_IMAGE_MISSING", project_key="alpha", severity="warning",
                                 title="The pinned tool image is missing", ids={"tool": "ruff"}, link=None,
                                 config=config, now=BASE)
    second = notifications.notify(db, event="TOOL_IMAGE_MISSING", project_key="beta", severity="warning",
                                  title="The pinned tool image is missing", ids={"tool": "ruff"}, link=None,
                                  config=config, now=BASE)

    assert first is not None and second is not None
    assert second["deduplicated"] is False
    assert len(_rows(db)) == 2


def test_the_dedupe_check_and_the_insert_are_one_immediate_transaction(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch
) -> None:
    db = _db(tmp_path)
    statements: list[str] = []
    real_connect = notifications.connect

    def traced(path: Path) -> Any:
        conn = real_connect(path)
        conn.set_trace_callback(lambda sql: statements.append(" ".join(str(sql).split())))
        return conn

    monkeypatch.setattr(notifications, "connect", traced)

    notifications.notify(db, event="REPORT_READY", project_key="svc", severity="info", title="a",
                         ids={"run_id": "RUN-1"}, link=None,
                         config={"notifications": {"events": ["REPORT_READY"]}}, now=BASE)

    # The check and the insert are one write transaction, taken immediately: no other writer can slip between them.
    assert statements[0] == "BEGIN IMMEDIATE"
    assert any(statement.startswith("INSERT INTO notification_outbox") for statement in statements)
    assert "COMMIT" in statements


def test_a_body_whose_ids_alone_exceed_the_cap_is_still_valid_json() -> None:
    document = _document(ids={"models": ",".join(f"model-{index:04d}" for index in range(400))})

    for fmt in ("generic", "discord"):
        body, _headers = notifications.webhook_body(document, fmt)
        assert len(body) <= notifications.WEBHOOK_BODY_LIMIT
        json.loads(body.decode("utf-8"))  # valid JSON, not a slice of one

    body, _headers = notifications.webhook_body(document, "ntfy")
    assert len(body) <= notifications.WEBHOOK_BODY_LIMIT
    body.decode("utf-8")  # a whole UTF-8 sequence, not half of one


def test_a_body_with_multibyte_text_is_never_cut_mid_character() -> None:
    document = _document(title="\u00e9" * 3000, ids={"models": "\u00e9" * 3000})

    for fmt in notifications.WEBHOOK_FORMATS:
        body, _headers = notifications.webhook_body(document, fmt)
        assert len(body) <= notifications.WEBHOOK_BODY_LIMIT
        body.decode("utf-8")


def test_the_report_ready_notification_fires_after_the_report_is_written() -> None:
    from agi_maestro import verification

    source = Path(verification.__file__).read_text(encoding="utf-8")
    start = source.index("def finalize_verified_report(")
    end = source.index("\ndef ", start + 1)
    body = source[start:end]

    written = body.index("generate_review_report(")
    guard = body.index('if final_audit_status == "READY_FOR_REVIEW" and review_md_path is not None:')
    notified = body.index("event=notifications.REPORT_READY")
    # The report is on disk before the event fires, and the event only fires when there is a file to open.
    assert written < guard < notified

