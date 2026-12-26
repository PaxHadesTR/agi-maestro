"""End-to-end MCP activation tests over the stdio JSON-RPC server.

Covers the remaining live behaviour:
- protocol resilience of MCPStdioServer (Content-Length framing, notifications, unknown methods, ping);
- a full controlled audit: publish -> second-pass verification -> finalize -> findings retrieval.
"""

from __future__ import annotations

import hashlib
import io
import json
import subprocess
import sys
from pathlib import Path
from typing import Any

import pytest

REPO_ROOT = Path(__file__).resolve().parents[1]

from agi_maestro.db import connect, initialize
from agi_maestro.mcp_server import AuditorMCPDispatcher, MCPStdioServer
from agi_maestro.verification import compute_excerpt_sha256


def _setup_controlled_git_project(tmp_path: Path) -> tuple[Path, Path, str]:
    db_path = tmp_path / "database" / "auditor.db"
    repo_path = tmp_path / "ctrl_repo"
    (repo_path / "src").mkdir(parents=True, exist_ok=True)
    app_py = repo_path / "src" / "service.py"
    app_lines = [
        "def authenticate_token(expected: str, provided: str) -> bool:",
        "    # Real test defect: direct string compare without hmac.compare_digest",
        "    return expected == provided",
    ]
    app_py.write_text("\n".join(app_lines) + "\n", encoding="utf-8")

    subprocess.run(["git", "init"], cwd=repo_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.email", "audit-test@local.invalid"], cwd=repo_path, check=True, capture_output=True)
    subprocess.run(["git", "config", "user.name", "Audit Test"], cwd=repo_path, check=True, capture_output=True)
    subprocess.run(["git", "add", "."], cwd=repo_path, check=True, capture_output=True)
    subprocess.run(["git", "commit", "-m", "initial controlled project"], cwd=repo_path, check=True, capture_output=True)
    base_commit = subprocess.run(
        ["git", "rev-parse", "HEAD"], cwd=repo_path, check=True, capture_output=True, text=True
    ).stdout.strip()

    initialize(db_path)
    with connect(db_path) as conn:
        conn.execute(
            """INSERT INTO projects(project_key, display_name, repo_path, antigravity_project_id)
               VALUES('ctrl-test-proj', 'Controlled Test Repo', ?, 'proj-ctrl-1')""",
            (str(repo_path),),
        )
        conn.execute(
            """INSERT INTO audit_runs(run_id, project_key, status, base_commit, working_tree_hash, agent_conversation_id)
               VALUES('RUN-CTRL-1', 'ctrl-test-proj', 'DISPATCHED', ?, 'treehash-ctrl', 'primary-conv-1')""",
            (base_commit,),
        )
        conn.commit()
    return db_path, repo_path, base_commit


def test_01_stdio_server_protocol_resilience(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """Content-Length framing, silent notifications, unknown-method errors and clean EOF exit."""
    db_path, _, _ = _setup_controlled_git_project(tmp_path)
    dispatcher = AuditorMCPDispatcher(db_path=db_path, app_home=tmp_path)
    server = MCPStdioServer(dispatcher)

    messages = [
        {"jsonrpc": "2.0", "id": 1, "method": "initialize",
         "params": {"protocolVersion": "2025-11-25", "clientInfo": {"name": "antigravity", "version": "2.32.1"}}},
        {"jsonrpc": "2.0", "method": "notifications/initialized", "params": {}},
        {"jsonrpc": "2.0", "method": "notifications/cancelled", "params": {"requestId": 999}},
        {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
        {"jsonrpc": "2.0", "id": 6, "method": "nonexistent/method", "params": {}},
        {"jsonrpc": "2.0", "id": 7, "method": "ping", "params": {}},
    ]
    in_buf = io.BytesIO()
    for m in messages:
        raw = json.dumps(m, ensure_ascii=False).encode("utf-8")
        in_buf.write(f"Content-Length: {len(raw)}\r\n\r\n".encode("ascii") + raw)
    in_buf.seek(0)
    out_buf = io.BytesIO()
    monkeypatch.setattr(sys, "stdin", io.TextIOWrapper(in_buf, encoding="utf-8"))
    monkeypatch.setattr(sys, "stdout", io.TextIOWrapper(out_buf, encoding="utf-8"))

    server.serve_forever()  # EOF ends the session cleanly

    out_buf.seek(0)
    frames = []
    remaining = out_buf.read()
    while remaining:
        head, _, rest = remaining.partition(b"\r\n\r\n")
        length = None
        for line in head.split(b"\r\n"):
            k, _, v = line.partition(b":")
            if k.strip().lower() == b"content-length":
                length = int(v.strip())
        assert length is not None
        body, remaining = rest[:length], rest[length:]
        frames.append(json.loads(body.decode("utf-8")))

    # initialize echoes the requested protocol version
    assert frames[0]["result"]["protocolVersion"] == "2025-11-25"
    # notifications must not emit a frame
    assert [f.get("id") for f in frames] == [1, 2, 6, 7]
    visible_names = {t["name"] for t in frames[1]["result"]["tools"]}
    assert {"agimaestro_get_status", "agimaestro_get_context", "agimaestro_list_findings",
            "agimaestro_publish_report", "agimaestro_submit_verification",
            "agimaestro_finalize_verified_report"}.issubset(visible_names)
    # unknown method returns -32601, ping recovers
    assert frames[2]["error"]["code"] == -32601
    assert frames[3]["result"] == {}


def test_04_end_to_end_controlled_project_audit_and_restart(tmp_path: Path) -> None:
    """Two MCP sessions on the same DB: publish a finding, then verify, finalize and list findings."""
    db_path, repo_path, base_commit = _setup_controlled_git_project(tmp_path)
    target_file = repo_path / "src" / "service.py"
    target_bytes = target_file.read_bytes()
    file_sha = hashlib.sha256(target_bytes).hexdigest()
    excerpt = "    return expected == provided"
    excerpt_sha = compute_excerpt_sha256(excerpt)

    def _session(messages: list[dict[str, Any]]) -> list[dict[str, Any]]:
        server = MCPStdioServer(AuditorMCPDispatcher(db_path=db_path, app_home=tmp_path))
        return [server.handle_jsonrpc_message(m) for m in messages]  # type: ignore[misc]

    # Session 1: initialize, list tools, inspect context, publish primary finding, check error recovery.
    res1 = _session(
        [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "agimaestro_get_context", "arguments": {"project_key": "ctrl-test-proj"}}},
            {
                "jsonrpc": "2.0",
                "id": 4,
                "method": "tools/call",
                "params": {
                    "name": "agimaestro_publish_report",
                    "arguments": {
                        "project_key": "ctrl-test-proj",
                        "run_id": "RUN-CTRL-1",
                        "findings": [
                            {
                                "finding_id": "F-CTRL-1",
                                "fingerprint": "fp-ctrl-timing-compare",
                                "title": "Non-constant-time token comparison",
                                "category": "security",
                                "severity": "HIGH",
                                "confidence": "CONFIRMED",
                                "file_path": "src/service.py",
                                "symbol": "authenticate_token",
                                "line_start": 1,
                                "line_end": 3,
                                "evidence": "Uses == string equality on secret tokens",
                                "impact": "Timing side-channel disclosure",
                                "recommendation": "Use hmac.compare_digest(expected, provided)",
                            }
                        ],
                    },
                },
            },
            # Missing project returns a clean MCP tool error and keeps the server alive
            {"jsonrpc": "2.0", "id": 5, "method": "tools/call",
             "params": {"name": "agimaestro_get_context", "arguments": {"project_key": "missing-proj"}}},
            {"jsonrpc": "2.0", "id": 6, "method": "ping", "params": {}},
        ]
    )
    ctx_out = res1[2]["result"]["structuredContent"]
    assert ctx_out["project"]["project_key"] == "ctrl-test-proj"  # Must NOT be redacted!
    assert res1[3]["result"]["isError"] is False, res1[3]
    pub_out = res1[3]["result"]["structuredContent"]
    assert pub_out["project_key"] == "ctrl-test-proj"
    assert pub_out["status"] == "VERIFICATION_PENDING"
    vrun_id = pub_out["verification_run_id"]
    snap_id = pub_out["snapshot_id"]

    assert res1[4]["result"]["isError"] is True
    assert res1[5]["result"] == {}

    # Session 2 (simulated disconnect/restart on same DB): second-pass verification + finalize + findings retrieval.
    res2 = _session(
        [
            {"jsonrpc": "2.0", "id": 10, "method": "initialize", "params": {"protocolVersion": "2025-11-25"}},
            {
                "jsonrpc": "2.0",
                "id": 11,
                "method": "tools/call",
                "params": {
                    "name": "agimaestro_get_verification_context",
                    "arguments": {"audit_run_id": "RUN-CTRL-1", "verification_run_id": vrun_id},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 12,
                "method": "tools/call",
                "params": {
                    "name": "agimaestro_submit_verification",
                    "arguments": {
                        "audit_run_id": "RUN-CTRL-1",
                        "verification_run_id": vrun_id,
                        "verifier_conversation_id": "verifier-conv-independent-1",
                        "verifier_metadata": {
                            "verifier_model_id": "gemini-4-argon-high",
                            "invocation_mechanism": "mcp_direct",
                        },
                        "verification_results": [
                            {
                                "candidate_finding_id": "F-CTRL-1",
                                "verdict": "CONFIRMED",
                                "verified_severity": "HIGH",
                                "verified_confidence": "CONFIRMED",
                                "technical_rationale": "Confirmed line 3 uses non-constant-time == on tokens.",
                                "source_evidence": {
                                    "file_path": "src/service.py",
                                    "line_start": 3,
                                    "line_end": 3,
                                    "symbol": "authenticate_token",
                                    "excerpt": excerpt,
                                    "excerpt_sha256": excerpt_sha,
                                    "file_sha256": file_sha,
                                    "snapshot_id": snap_id,
                                    "base_commit_sha": base_commit,
                                },
                                "remediation_review": "Replace with hmac.compare_digest",
                                "remediation_safe": True,
                                "acceptance_criteria": "Use constant-time comparison",
                                "reviewed_file_hashes": {"src/service.py": file_sha},
                            }
                        ],
                    },
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 13,
                "method": "tools/call",
                "params": {
                    "name": "agimaestro_get_verification_status",
                    "arguments": {"audit_run_id": "RUN-CTRL-1", "verification_run_id": vrun_id},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 14,
                "method": "tools/call",
                "params": {
                    "name": "agimaestro_finalize_verified_report",
                    "arguments": {"audit_run_id": "RUN-CTRL-1", "verification_run_id": vrun_id},
                },
            },
            {
                "jsonrpc": "2.0",
                "id": 15,
                "method": "tools/call",
                "params": {
                    "name": "agimaestro_list_findings",
                    "arguments": {"project_key": "ctrl-test-proj", "run_id": "RUN-CTRL-1"},
                },
            },
        ]
    )
    assert res2[1]["result"]["isError"] is False, res2[1]
    vctx = res2[1]["result"]["structuredContent"]
    assert vctx["audit_run_id"] == "RUN-CTRL-1"
    assert len(vctx["candidate_claims"]) == 1

    assert res2[2]["result"]["isError"] is False, res2[2]
    sub_out = res2[2]["result"]["structuredContent"]
    assert sub_out["all_candidates_resolved"] is True

    assert res2[3]["result"]["isError"] is False, res2[3]
    vstat = res2[3]["result"]["structuredContent"]
    assert vstat["confirmed_count"] == 1

    assert res2[4]["result"]["isError"] is False, res2[4]
    fin_out = res2[4]["result"]["structuredContent"]
    assert fin_out["status"] == "READY_FOR_REVIEW"
    assert fin_out["project_key"] == "ctrl-test-proj"
    report_path = Path(fin_out["review_report_path"])
    assert report_path.exists()
    assert "Non-constant-time token comparison" in report_path.read_text(encoding="utf-8")

    findings_out = res2[5]["result"]["structuredContent"]
    assert findings_out["project_key"] == "ctrl-test-proj"
    assert findings_out["count"] == 1
