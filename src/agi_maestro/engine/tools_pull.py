"""The ``tools_pull`` job kind: `tools pull` as an Engine job (ADR 0019 §2.1).

A pull downloads container images and pinned assets, which can take minutes, so the GUI's ``tools.pull`` family does
not hold the request that asked for it: it enqueues this job and answers its id and its log. The job runs
``cli.tools_pull_plan`` and ``cli.pull_tool_images`` — the functions ``agimaestro tools pull`` runs after its typed
confirmation — so the images and the assets downloaded are the ones the confirmation named, and the terminal and the
GUI have one implementation of the download.

The payload is ``{"tools": [names], "assets": bool, "trigger": "gui"}``: the tool names the confirmation named (an
empty list is the command's own selection, every non-optional entry) and whether the pinned assets are downloaded
too. The job's result is a short document — the tools pulled, skipped and failed, and one line per asset — and its
log is the job's own log: the progress lines go to stdout, which the Engine writes to
``logs/engine/job-<job_id>.log``.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Mapping

from agi_maestro import cli_exit, redaction
from agi_maestro.engine import kinds

TOOLS_PULL_KIND = "tools_pull"


def _names(value: Any) -> list[str]:
    """The tool names a payload carries, in the order given, without duplicates."""
    if value is None:
        return []
    if isinstance(value, str) or not isinstance(value, (list, tuple)):
        raise ValueError("the tools to pull must be an array of tool names")
    names: list[str] = []
    for entry in value:
        name = str(entry or "").strip()
        if name and name not in names:
            names.append(name)
    return names


def _document(result: Mapping[str, Any]) -> dict[str, Any]:
    """What the job row keeps of a pull: the tools by name and one line per asset, never the whole record."""
    return {
        "status": "FAILED" if result.get("failed") else "PULLED",
        "pulled": [str(entry.get("tool") or "") for entry in result.get("pulled") or []],
        "skipped": [str(entry.get("tool") or "") for entry in result.get("skipped") or []],
        "failed": [str(entry.get("tool") or "") for entry in result.get("failed") or []],
        "assets": [
            f"{entry.get('tool')}:{entry.get('asset')}:{entry.get('status')}"
            for entry in result.get("assets") or []
        ],
    }


def tools_pull_handler(ctx: kinds.JobContext) -> kinds.HandlerResult:
    """Download the pinned images and assets the confirmation named, exactly as `tools pull` does."""
    from agi_maestro import cli

    try:
        names = _names(ctx.payload.get("tools"))
    except ValueError as exc:
        return kinds.failed(str(exc))
    assets = ctx.payload.get("assets") is not False
    home = Path(ctx.app_home)
    ctx.set_step("plan")
    try:
        plan = cli.tools_pull_plan(names, home=home)
    except cli_exit.CliExit as exc:
        # The command's own refusal (an unknown tool, a malformed tools.json, no container runtime): nothing is
        # downloaded, and the reason is the job's error.
        return kinds.failed(str(exc))
    ctx.set_step("pull")
    try:
        result = cli.pull_tool_images(plan, home=home, assets=assets)
    except Exception as exc:  # noqa: BLE001 - a crashing pull is a retry, never a lost job
        return kinds.failed(redaction.sanitize_exception(exc), retry=True)
    document = _document(result)
    if document["status"] == "FAILED":
        return kinds.failed(f"{len(document['failed'])} tool image(s) could not be pulled")
    return kinds.succeeded(document)


def register_tools_pull_kind() -> kinds.Handler:
    """Register the ``tools_pull`` kind; a second call replaces the same handler."""
    return kinds.register(TOOLS_PULL_KIND, tools_pull_handler)


register_tools_pull_kind()
