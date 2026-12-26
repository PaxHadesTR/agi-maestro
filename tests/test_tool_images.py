"""Tool images are never pulled during an audit (ADR 0014 §4, "The program never installs a tool").

These tests reuse the ``FakeRunner`` and ``use_tools`` fixtures from ``tests/test_tool_runner.py``: no test starts
Docker, pulls a real image or runs a real tool binary.
"""

from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import ci_check, cli, tool_runner  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.repair import TOOL_RECHECK_PASSED, TOOL_RECHECK_UNVERIFIED, tool_recheck  # noqa: E402
from agi_maestro.tool_runner import (  # noqa: E402
    MODE_CONTAINER,
    MODE_NOT_AVAILABLE,
    MODE_PATH,
    STATUS_ERROR,
    STATUS_NOT_AVAILABLE,
    STATUS_RAN,
    container_command,
    load_tools,
    run_tool,
)
from test_rubrics import _cli, _no_tty, _tty  # noqa: E402
from test_tool_fix_acceptance import _recheck_db  # noqa: E402
from test_tool_runner import (  # noqa: E402
    APP_PY,
    GITLEAKS_JSON,
    PROJECT_KEY,
    _repo,
    no_binaries,  # noqa: F401 (a fixture)
    use_tools,  # noqa: F401 (a fixture)
)


@pytest.fixture(autouse=True)
def _reset_cli_state() -> Any:
    """`cli.JSON_MODE` and `cli._DOCUMENT_PRINTED` are process state: never let one test reach the next."""
    yield
    cli.JSON_MODE = False
    cli._DOCUMENT_PRINTED = False


def test_container_command_includes_pull_never_before_image(tmp_path: Path) -> None:
    spec = load_tools()["gitleaks"]
    runtime = ci_check.DockerRuntime(command=["docker"], translate_paths=False, server_version="27.0.0")
    cmd = container_command(runtime, spec, tmp_path, "agimaestro-tool-test")
    pull_index = cmd.index("--pull")
    assert cmd[pull_index + 1] == "never"
    assert pull_index < cmd.index(spec.image)


def test_missing_image_is_not_available_and_never_runs_docker_run(
    tmp_path: Path, use_tools: Any, no_binaries: None  # noqa: F811
) -> None:
    spec = load_tools()["gitleaks"]
    fake = use_tools(missing_images={spec.image}, outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})

    result = run_tool(spec, repo, project_key=PROJECT_KEY)

    assert result.status == STATUS_NOT_AVAILABLE
    assert spec.image in result.reason
    assert "agimaestro tools pull" in result.reason
    assert [call for call in fake.calls if call[:2] == ["docker", "run"]] == []
    assert [call for call in fake.calls if call[:2] == ["docker", "pull"]] == []


def test_missing_image_falls_back_to_path_when_binary_exists(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, use_tools: Any  # noqa: F811
) -> None:
    spec = load_tools()["gitleaks"]
    fake = use_tools(
        missing_images={spec.image},
        outputs={"gitleaks": GITLEAKS_JSON},
        versions={"gitleaks": "8.30.1\n"},
    )
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}" if name == spec.binary else None)
    repo = _repo(tmp_path, {"src/app.py": APP_PY})

    result = run_tool(spec, repo, project_key=PROJECT_KEY)

    assert result.status == STATUS_RAN
    assert result.mode == MODE_PATH
    assert [call for call in fake.calls if call[:2] == ["docker", "run"]] == []


def test_present_image_runs_in_container_mode(
    tmp_path: Path, use_tools: Any, no_binaries: None  # noqa: F811
) -> None:
    spec = load_tools()["gitleaks"]
    fake = use_tools(outputs={"gitleaks": GITLEAKS_JSON})
    repo = _repo(tmp_path, {"src/app.py": APP_PY})

    result = run_tool(spec, repo, project_key=PROJECT_KEY)

    assert result.status == STATUS_RAN
    assert result.mode == MODE_CONTAINER
    assert len([call for call in fake.calls if call[:2] == ["docker", "run"]]) == 1


def test_tools_status_json_reports_presence_without_running_or_pulling(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    use_tools: Any,  # noqa: F811
) -> None:
    specs = load_tools()
    missing = {specs["gitleaks"].image, specs["ruff"].image}
    fake = use_tools(missing_images=missing)
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/ruff" if name == "ruff" else None)

    _cli(tmp_path, monkeypatch, ["tools", "status", "--json"])
    cli.run()

    payload = json.loads(capsys.readouterr().out)
    assert payload["runtime"]["available"] is True
    by_name = {entry["name"]: entry for entry in payload["tools"]}
    assert by_name["gitleaks"]["image"] == specs["gitleaks"].image
    assert by_name["gitleaks"]["image_present"] is False
    assert by_name["gitleaks"]["path_available"] is False
    assert by_name["gitleaks"]["mode"] == MODE_NOT_AVAILABLE

    assert by_name["ruff"]["image_present"] is False
    assert by_name["ruff"]["path_available"] is True
    assert by_name["ruff"]["mode"] == MODE_PATH

    assert by_name["zizmor"]["image_present"] is True
    assert by_name["zizmor"]["mode"] == MODE_CONTAINER

    assert [call for call in fake.calls if call[:2] == ["docker", "run"]] == []
    assert [call for call in fake.calls if call[:2] == ["docker", "pull"]] == []


def test_tools_pull_refuses_without_tty_and_under_advisor(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    use_tools: Any,  # noqa: F811
) -> None:
    specs = load_tools()
    fake = use_tools(missing_images={specs["gitleaks"].image})

    _no_tty(monkeypatch)
    _cli(tmp_path, monkeypatch, ["tools", "pull"])
    with pytest.raises(SystemExit) as exc:
        cli.run()
    assert exc.value.code == 3
    assert [call for call in fake.calls if call[:2] == ["docker", "pull"]] == []

    _tty(monkeypatch, typed="pull 1 tool image(s)")
    monkeypatch.setenv(cli.ENV_ROLE, cli.ROLE_ADVISOR)
    _cli(tmp_path, monkeypatch, ["tools", "pull"])
    with pytest.raises(SystemExit) as exc:
        cli.run()
    assert exc.value.code == 3
    assert [call for call in fake.calls if call[:2] == ["docker", "pull"]] == []


def test_tools_pull_downloads_only_missing_images_by_digest_when_confirmed(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    use_tools: Any,  # noqa: F811
) -> None:
    specs = load_tools()
    missing = [specs["gitleaks"].image, specs["ruff"].image]
    fake = use_tools(missing_images=missing)

    _tty(monkeypatch, typed="pull 2 tool image(s)")
    _cli(tmp_path, monkeypatch, ["tools", "pull", "--json"])
    cli.run()

    payload = json.loads(capsys.readouterr().out)
    assert [item["image"] for item in payload["pulled"]] == missing
    # A plain pull skips an optional entry (ADR 0017 §2), so the readiness probe is not among the skipped ones.
    assert len(payload["skipped"]) == len([spec for spec in specs.values() if not spec.optional]) - 2
    assert payload["failed"] == []

    pull_calls = [call for call in fake.calls if call[:2] == ["docker", "pull"]]
    assert pull_calls == [["docker", "pull", image] for image in missing]
    assert all("@sha256:" in call[-1] for call in pull_calls)


def test_tools_pull_declined_confirmation_pulls_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    use_tools: Any,  # noqa: F811
) -> None:
    specs = load_tools()
    fake = use_tools(missing_images={specs["gitleaks"].image})

    _tty(monkeypatch, typed="no")
    _cli(tmp_path, monkeypatch, ["tools", "pull"])
    with pytest.raises(SystemExit) as exc:
        cli.run()
    assert exc.value.code == 3
    assert [call for call in fake.calls if call[:2] == ["docker", "pull"]] == []


def test_tool_recheck_with_missing_image_is_unverified_not_passed(
    tmp_path: Path, use_tools: Any, no_binaries: None  # noqa: F811
) -> None:
    repo, db, finding = _recheck_db(tmp_path)
    spec = load_tools()["gitleaks"]
    use_tools(missing_images={spec.image}, outputs={"gitleaks": "[]"})

    recheck = tool_recheck(repo, finding, db_path=db)

    assert recheck["status"] == TOOL_RECHECK_UNVERIFIED
    assert recheck["status"] != TOOL_RECHECK_PASSED
    assert spec.image in recheck["reason"]
    assert "agimaestro tools pull" in recheck["reason"]


def test_tools_status_without_runtime_reports_unknown_image_presence(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    use_tools: Any,  # noqa: F811
    no_binaries: None,  # noqa: F811
) -> None:
    use_tools(docker_version=None)

    _cli(tmp_path, monkeypatch, ["tools", "status", "--json"])
    cli.run()
    payload = json.loads(capsys.readouterr().out)
    assert payload["runtime"]["available"] is False
    assert all(entry["image_present"] is None for entry in payload["tools"])

    cli._DOCUMENT_PRINTED = False
    _cli(tmp_path, monkeypatch, ["tools", "status"])
    cli.run()
    text = capsys.readouterr().out
    assert "unknown (no container runtime)" in text
    assert "(missing)" not in text


def test_failed_image_probe_returns_none_and_errors_in_run_tool(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    use_tools: Any,  # noqa: F811
) -> None:
    spec = load_tools()["gitleaks"]
    fake = use_tools(outputs={"gitleaks": GITLEAKS_JSON}, versions={"gitleaks": "8.30.1\n"})
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}" if name == spec.binary else None)
    runtime = ci_check.DockerRuntime(command=["docker"], translate_paths=False, server_version="27.0.0")

    def failing_probe(cmd: list[str], *, timeout: float = 60, cwd: str | None = None) -> subprocess.CompletedProcess:
        if cmd[:3] == ["docker", "image", "inspect"]:
            raise subprocess.TimeoutExpired(cmd, timeout)
        return fake(cmd, timeout=timeout, cwd=cwd)

    monkeypatch.setattr(ci_check, "RUN", failing_probe)
    assert ci_check.inspect_image_exists(runtime, spec.image) is None
    assert ci_check._image_exists(runtime, spec.image) is False

    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    result = run_tool(spec, repo, project_key=PROJECT_KEY)

    assert result.status == STATUS_ERROR
    assert not result.mode
    assert "probe" in result.reason.lower()
    assert "not present" not in result.reason.lower()


def test_tools_pull_reports_probe_failure_and_skips_nothing(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    use_tools: Any,  # noqa: F811
) -> None:
    specs = load_tools()
    broken_image = specs["gitleaks"].image
    fake = use_tools()

    def failing_inspect(cmd: list[str], *, timeout: float = 60, cwd: str | None = None) -> subprocess.CompletedProcess:
        if cmd[:3] == ["docker", "image", "inspect"] and cmd[-1] == broken_image:
            return subprocess.CompletedProcess(cmd, returncode=1, stdout="", stderr="Cannot connect to the Docker daemon")
        return fake(cmd, timeout=timeout, cwd=cwd)

    monkeypatch.setattr(ci_check, "RUN", failing_inspect)
    _tty(monkeypatch, typed="no")
    _cli(tmp_path, monkeypatch, ["tools", "pull", "--tool", "gitleaks", "--json"])
    with pytest.raises(SystemExit) as exc:
        cli.run()
    assert exc.value.code != 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["skipped"] == []
    assert payload["pulled"] == []
    assert len(payload["failed"]) == 1
    assert payload["failed"][0]["image"] == broken_image
    assert "probe" in payload["failed"][0]["error"].lower()
    assert [call for call in fake.calls if call[:2] == ["docker", "pull"]] == []


def test_tool_recheck_with_different_version_or_mode_is_unverified(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    use_tools: Any,  # noqa: F811
) -> None:
    repo, db, finding = _recheck_db(tmp_path)
    spec = load_tools()["gitleaks"]
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}" if name == spec.binary else None)
    use_tools(
        missing_images={spec.image},
        outputs={"gitleaks": "[]"},
        versions={"gitleaks": "8.29.0\n"},
    )

    # Audit recorded container mode and version 8.30.1; recheck ran in path mode with 8.29.0.
    finding_with_mode = {
        **finding,
        "tool_evidence_json": json.dumps(
            {"tool": "gitleaks", "version": spec.version, "mode": MODE_CONTAINER, "rule": "generic-api-key"}
        ),
    }
    recheck = tool_recheck(repo, finding_with_mode, db_path=db)

    assert recheck["status"] == TOOL_RECHECK_UNVERIFIED
    assert recheck["status"] != TOOL_RECHECK_PASSED
    assert "8.29.0" in recheck["reason"]
    assert spec.version in recheck["reason"]
    assert MODE_PATH in recheck["reason"]
    assert MODE_CONTAINER in recheck["reason"]


def test_tools_status_reports_pinned_version_and_path_binary_version(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    use_tools: Any,  # noqa: F811
) -> None:
    specs = load_tools()
    use_tools(missing_images={specs["ruff"].image}, versions={"ruff": "ruff 0.14.0\n"})
    monkeypatch.setattr("shutil.which", lambda name: "/usr/bin/ruff" if name == "ruff" else None)

    _cli(tmp_path, monkeypatch, ["tools", "status", "--json"])
    cli.run()

    payload = json.loads(capsys.readouterr().out)
    by_name = {entry["name"]: entry for entry in payload["tools"]}
    assert by_name["ruff"]["mode"] == MODE_PATH
    assert by_name["ruff"]["pinned_version"] == specs["ruff"].version
    assert by_name["ruff"]["version"] == "ruff 0.14.0"
    assert by_name["zizmor"]["mode"] == MODE_CONTAINER
    assert by_name["zizmor"]["pinned_version"] == specs["zizmor"].version
    assert by_name["zizmor"]["version"] == specs["zizmor"].version


def test_tools_status_explains_a_tool_that_cannot_run(
    tmp_path: Path, use_tools: Any, no_binaries: None  # noqa: F811
) -> None:
    specs = load_tools()
    use_tools(docker_version=None)

    without_runtime = tool_runner.tool_status(specs["gitleaks"], None, home=tmp_path)
    use_tools(missing_images={specs["gitleaks"].image})
    runtime = ci_check.DockerRuntime(command=["docker"], translate_paths=False, server_version="28.0.0")
    missing_image = tool_runner.tool_status(specs["gitleaks"], runtime, home=tmp_path)

    # The GUI's Detail is never a dash: it says why the tool cannot run, and the same reasons `run_tool` records.
    assert without_runtime["mode"] == MODE_NOT_AVAILABLE
    assert specs["gitleaks"].binary in without_runtime["reason"]
    assert missing_image["mode"] == MODE_NOT_AVAILABLE
    assert specs["gitleaks"].image in missing_image["reason"]
    assert "agimaestro tools pull" in missing_image["reason"]


def test_a_path_mode_run_warns_about_nothing_and_keeps_the_fallback_reason(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, use_tools: Any  # noqa: F811
) -> None:
    spec = load_tools()["gitleaks"]
    fake = use_tools(
        missing_images={spec.image},
        outputs={"gitleaks": GITLEAKS_JSON},
        versions={"gitleaks": "8.30.1\n"},
    )
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}" if name == spec.binary else None)
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)

    result = run_tool(spec, repo, project_key=PROJECT_KEY, db_path=db, run_id="RUN-1")

    assert result.status == STATUS_RAN
    assert result.mode == MODE_PATH
    assert spec.image in str(result.reason)
    # The tool ran: a missing image is a fallback note on the record, not a warning to the owner.
    with connect(db) as conn:
        assert conn.execute(
            "SELECT COUNT(*) FROM notification_outbox WHERE event='TOOL_IMAGE_MISSING'"
        ).fetchone()[0] == 0


def test_tools_status_puts_the_image_pin_on_its_own_line(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    use_tools: Any,  # noqa: F811
) -> None:
    specs = load_tools()
    use_tools(holders={"agimaestro-keep-gitleaks": specs["gitleaks"].image})

    _cli(tmp_path, monkeypatch, ["tools", "status"])
    cli.run()

    lines = capsys.readouterr().out.splitlines()
    head = next(line for line in lines if line.strip().startswith("gitleaks"))
    assert f"image={specs['gitleaks'].image}" not in head
    assert f"mode={MODE_CONTAINER}" in head
    image_line = next(line for line in lines if specs["gitleaks"].image in line)
    assert image_line.startswith("    image=")
    assert image_line.rstrip().endswith(")") or "(present)" in image_line


def test_tools_status_asks_the_tools_side_by_side_and_keeps_their_order(
    monkeypatch: pytest.MonkeyPatch, tmp_path: Path
) -> None:
    """One after the other, a few slow container commands per tool added up to a minute on a busy computer."""
    import threading

    together = threading.Barrier(2, timeout=20)  # passes only when two tools are asked about at the same time

    def slow(spec: Any, runtime: Any, *, home: Any = None) -> dict[str, Any]:
        if spec.name in names[:2]:
            together.wait()
        return {"name": spec.name}

    names = [spec.name for spec in tool_runner.load_tools().values()]
    monkeypatch.setattr(tool_runner.ci_check, "docker_runtime", lambda: None)
    monkeypatch.setattr(tool_runner, "tool_status", slow)
    assert [tool["name"] for tool in tool_runner.tools_status(tmp_path)["tools"]] == names


def test_tools_status_honours_skip_tools_env(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    use_tools: Any,  # noqa: F811
) -> None:
    use_tools()
    monkeypatch.setenv(tool_runner.SKIP_TOOLS_ENV, "1")

    _cli(tmp_path, monkeypatch, ["tools", "status", "--json"])
    cli.run()

    payload = json.loads(capsys.readouterr().out)
    assert all(entry["mode"] == MODE_NOT_AVAILABLE for entry in payload["tools"])
    assert all(tool_runner.SKIP_TOOLS_ENV in entry["reason"] for entry in payload["tools"])


def test_docs_cli_scopes_no_auto_download_to_container_images() -> None:
    cli_doc = (Path(__file__).resolve().parents[1] / "docs" / "cli.md").read_text(encoding="utf-8")
    pull_line = next(line for line in cli_doc.splitlines() if "`tools pull`" in line)
    assert "container images" in pull_line.lower() or "tool image" in pull_line.lower()
    assert "osv" in pull_line.lower()


def test_path_mode_run_records_container_fallback_reason(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    use_tools: Any,  # noqa: F811
) -> None:
    spec = load_tools()["gitleaks"]
    repo = _repo(tmp_path, {"src/app.py": APP_PY})
    monkeypatch.setattr("shutil.which", lambda name: f"/usr/bin/{name}" if name == spec.binary else None)

    use_tools(missing_images={spec.image}, outputs={"gitleaks": GITLEAKS_JSON}, versions={"gitleaks": "8.30.1\n"})
    missing_res = run_tool(spec, repo, project_key=PROJECT_KEY)
    assert missing_res.status == STATUS_RAN
    assert missing_res.mode == MODE_PATH
    assert spec.image in missing_res.reason
    assert "agimaestro tools pull" in missing_res.reason

    use_tools(docker_version=None, outputs={"gitleaks": GITLEAKS_JSON}, versions={"gitleaks": "8.30.1\n"})
    no_runtime_res = run_tool(spec, repo, project_key=PROJECT_KEY)
    assert no_runtime_res.status == STATUS_RAN
    assert no_runtime_res.mode == MODE_PATH
    assert "no container runtime" in no_runtime_res.reason


def test_tools_pull_creates_a_never_started_holder_for_each_pulled_image(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    use_tools: Any,  # noqa: F811
) -> None:
    specs = load_tools()
    missing = [specs["gitleaks"].image, specs["ruff"].image]
    fake = use_tools(missing_images=missing)

    _tty(monkeypatch, typed="pull 2 tool image(s)")
    _cli(tmp_path, monkeypatch, ["tools", "pull", "--tool", "gitleaks", "--tool", "ruff", "--json"])
    cli.run()

    payload = json.loads(capsys.readouterr().out)
    assert payload["failed"] == []
    holders = {item["tool"]: item for item in payload["holders"]}
    assert holders["gitleaks"]["status"] == "created"
    assert holders["gitleaks"]["holder"] == "agimaestro-keep-gitleaks"
    assert holders["gitleaks"]["image"] == specs["gitleaks"].image
    assert holders["ruff"]["status"] == "created"

    create_calls = [call for call in fake.calls if call[1:2] == ["create"]]
    assert create_calls == [
        ["docker", "create", "--name", "agimaestro-keep-gitleaks", "--label", "agimaestro.keep=true",
         "--network", "none", specs["gitleaks"].image, "keep"],
        ["docker", "create", "--name", "agimaestro-keep-ruff", "--label", "agimaestro.keep=true",
         "--network", "none", specs["ruff"].image, "keep"],
    ]
    assert [call for call in fake.calls if call[1:2] == ["start"]] == []
    assert [call for call in fake.calls if call[1:2] == ["run"]] == []


def test_tools_pull_keeps_a_holder_that_matches_the_pin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    use_tools: Any,  # noqa: F811
) -> None:
    specs = load_tools()
    fake = use_tools(holders={"agimaestro-keep-gitleaks": specs["gitleaks"].image})

    _tty(monkeypatch)
    _cli(tmp_path, monkeypatch, ["tools", "pull", "--tool", "gitleaks", "--json"])
    cli.run()

    payload = json.loads(capsys.readouterr().out)
    assert payload["pulled"] == []
    assert payload["holders"] == [
        {"tool": "gitleaks", "holder": "agimaestro-keep-gitleaks", "image": specs["gitleaks"].image,
         "status": "ok", "error": ""}
    ]
    assert [call for call in fake.calls if call[1:2] in (["create"], ["rm"])] == []


def test_tools_pull_replaces_a_holder_left_by_an_older_pin(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    use_tools: Any,  # noqa: F811
) -> None:
    specs = load_tools()
    older = "ghcr.io/example/tools@sha256:" + "0" * 64
    fake = use_tools(holders={"agimaestro-keep-gitleaks": older})

    _tty(monkeypatch)
    _cli(tmp_path, monkeypatch, ["tools", "pull", "--tool", "gitleaks", "--json"])
    cli.run()

    payload = json.loads(capsys.readouterr().out)
    assert payload["holders"][0]["status"] == "replaced"
    assert fake.holders["agimaestro-keep-gitleaks"] == specs["gitleaks"].image

    rm_calls = [call for call in fake.calls if call[1:2] == ["rm"]]
    assert rm_calls == [["docker", "rm", "agimaestro-keep-gitleaks"]]
    assert all("-f" not in call for call in fake.calls)
    create_calls = [call for call in fake.calls if call[1:2] == ["create"]]
    assert create_calls == [
        ["docker", "create", "--name", "agimaestro-keep-gitleaks", "--label", "agimaestro.keep=true",
         "--network", "none", specs["gitleaks"].image, "keep"],
    ]
    assert fake.calls.index(rm_calls[0]) < fake.calls.index(create_calls[0])


def test_tools_pull_reports_a_holder_failure_without_failing_the_pull(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    use_tools: Any,  # noqa: F811
) -> None:
    specs = load_tools()
    use_tools(holder_failures={"agimaestro-keep-gitleaks": "Error: no space left on device"})

    _tty(monkeypatch)
    _cli(tmp_path, monkeypatch, ["tools", "pull", "--tool", "gitleaks", "--json"])
    cli.run()  # a holder failure is reported, never raised: the pull still exits 0

    payload = json.loads(capsys.readouterr().out)
    assert payload["failed"] == []
    assert payload["holders"][0]["status"] == "failed"
    assert "no space left" in payload["holders"][0]["error"]
    assert specs["gitleaks"].image == payload["holders"][0]["image"]

    cli._DOCUMENT_PRINTED = False
    _cli(tmp_path, monkeypatch, ["tools", "pull", "--tool", "gitleaks"])
    cli.run()
    captured = capsys.readouterr()
    assert "holder FAILED" in captured.err
    assert "no space left" in captured.err


def test_tools_status_reports_the_holder_column(
    tmp_path: Path,
    monkeypatch: pytest.MonkeyPatch,
    capsys: pytest.CaptureFixture[str],
    use_tools: Any,  # noqa: F811
) -> None:
    specs = load_tools()
    use_tools(holders={
        "agimaestro-keep-gitleaks": specs["gitleaks"].image,
        "agimaestro-keep-ruff": "ghcr.io/example/tools@sha256:" + "0" * 64,
    })

    _cli(tmp_path, monkeypatch, ["tools", "status", "--json"])
    cli.run()

    payload = json.loads(capsys.readouterr().out)
    by_name = {entry["name"]: entry for entry in payload["tools"]}
    assert by_name["gitleaks"]["holder"] == "ok"
    assert by_name["gitleaks"]["holder_name"] == "agimaestro-keep-gitleaks"
    assert by_name["ruff"]["holder"] == "stale"
    assert by_name["zizmor"]["holder"] == "missing"

    cli._DOCUMENT_PRINTED = False
    _cli(tmp_path, monkeypatch, ["tools", "status"])
    cli.run()
    text = capsys.readouterr().out
    assert "holder=ok" in text
    assert "holder=stale" in text
    assert "holder=missing" in text
