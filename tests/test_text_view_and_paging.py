"""agimaestro_list_findings paging behaviour (limit / offset / next_offset and argument validation)."""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest


from agi_maestro import mcp_server  # noqa: E402
from agi_maestro.db import initialize  # noqa: E402
from agi_maestro.mcp_server import AuditorMCPDispatcher, validate_strict_schema  # noqa: E402


@pytest.fixture()
def paged_dispatcher(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> AuditorMCPDispatcher:
    home = tmp_path / "home"
    db_path = home / "database" / "auditor.db"
    initialize(db_path)
    rows = [{"finding_id": f"F{i}"} for i in range(7)]

    def fake_list(_db: Any, **kw: Any) -> list[dict[str, Any]]:
        # Mimic the direct-SQLite path, which ignores limit/offset.
        assert kw["offset"] == 0
        return list(rows)

    monkeypatch.setattr(mcp_server, "list_project_findings", fake_list)
    return AuditorMCPDispatcher(db_path=db_path, app_home=home)


def _ids(result: dict[str, Any]) -> list[str]:
    return [f["finding_id"] for f in result["findings"]]


def test_list_findings_paging(paged_dispatcher: AuditorMCPDispatcher) -> None:
    out_schema = next(t for t in mcp_server.TOOL_DEFINITIONS if t["name"] == "agimaestro_list_findings")["outputSchema"]

    first = paged_dispatcher.call_tool("agimaestro_list_findings", {"project_key": "p", "limit": 3})
    assert _ids(first) == ["F0", "F1", "F2"] and first["count"] == 3 and first["next_offset"] == 3
    middle = paged_dispatcher.call_tool("agimaestro_list_findings", {"project_key": "p", "limit": 3, "offset": 3})
    assert _ids(middle) == ["F3", "F4", "F5"] and middle["next_offset"] == 6
    last = paged_dispatcher.call_tool("agimaestro_list_findings", {"project_key": "p", "limit": 3, "offset": 6})
    assert _ids(last) == ["F6"] and last["next_offset"] is None
    default = paged_dispatcher.call_tool("agimaestro_list_findings", {"project_key": "p"})
    assert default["count"] == 7 and default["offset"] == 0 and default["next_offset"] is None
    exact = paged_dispatcher.call_tool("agimaestro_list_findings", {"project_key": "p", "limit": 7})
    assert exact["next_offset"] is None
    for result in (first, middle, last, default):
        validate_strict_schema(result, out_schema, "output")


def test_list_findings_paging_with_offset_honouring_backend(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A backend that applies limit/offset itself must not get the offset double-applied."""
    home = tmp_path / "home"
    db_path = home / "database" / "auditor.db"
    initialize(db_path)
    rows = [{"finding_id": f"F{i}"} for i in range(7)]
    monkeypatch.setattr(
        mcp_server, "list_project_findings",
        lambda _db, **kw: rows[kw["offset"] : kw["offset"] + kw["limit"]],
    )
    d = AuditorMCPDispatcher(db_path=db_path, app_home=home)
    page = d.call_tool("agimaestro_list_findings", {"project_key": "p", "limit": 2, "offset": 4})
    assert _ids(page) == ["F4", "F5"] and page["next_offset"] == 6


@pytest.mark.parametrize("bad", [{"limit": 0}, {"limit": 51}, {"offset": -1}])
def test_list_findings_rejects_bad_paging_args(paged_dispatcher: AuditorMCPDispatcher, bad: dict[str, int]) -> None:
    with pytest.raises(ValueError):
        paged_dispatcher.call_tool("agimaestro_list_findings", {"project_key": "p", **bad})
