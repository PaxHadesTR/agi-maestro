"""Phase 2 of dynamic model routing: deterministic model probes (no real model calls here)."""

from __future__ import annotations

import json
import sys
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from typing import Any

import pytest


from agi_maestro import discovery  # noqa: E402
from agi_maestro import model_catalog as cat  # noqa: E402
from agi_maestro import model_probes as mp  # noqa: E402
from agi_maestro.agy_adapter import AntigravityCliAdapter  # noqa: E402
from agi_maestro.backends.base import (  # noqa: E402
    AttestationLevel,
    Discovery,
    DispatchRequest,
    DispatchResult,
    DispatchStatus,
    Eligibility,
    EligibilityReason,
    EligibilityRow,
    ModelInfo,
    QuotaReading,
)
from agi_maestro.db import initialize  # noqa: E402

LISTING = "\n".join([
    "gemini-4-argon-medium\tGemini 4 Argon (Medium)",
    "gemini-4-argon-high\tGemini 4 Argon (High)",
    "gemini-4-hydrogen-high\tGemini 4 Hydrogen (High)",
    "gemini-4-hydrogen-medium\tGemini 4 Hydrogen (Medium)",
    "gemini-4-hydrogen-xhigh\tGemini 4 Hydrogen (XHigh)",
    "gemini-3.8-flash-high\tGemini 3.8 Flash (High)",
    "claude-opus-5-5-high\tClaude Opus 5.5 (High)",
]) + "\n"


@pytest.fixture()
def db(tmp_path: Path) -> Path:
    path = tmp_path / "home" / "database" / "auditor.db"
    initialize(path)
    cat.sync_catalog(path, listing=LISTING)
    return path


def _perfect_answer() -> dict[str, Any]:
    files, truth = mp.load_suite()
    return {"findings": [
        {"file_path": d["file_path"], "line_start": d["line"], "line_end": d["line"], "symbol": d["symbol"],
         "title": d["title"], "severity": "HIGH", "evidence_excerpt": files[d["file_path"]][d["line"] - 1].strip()}
        for d in truth["defects"]
    ]}


def _fabricated_answer() -> dict[str, Any]:
    """Schema-valid but every citation is invented: a quality verdict, never a retryable format failure."""
    answer = _perfect_answer()
    for finding in answer["findings"]:
        finding["evidence_excerpt"] = "invented code that is not in the file"
    return answer


class FakeBackend:
    """A ``Backend`` that answers with canned ``DispatchResult``s and records the requests it received.

    ``answers`` are dicts of DispatchResult fields; the last one repeats, so a retry sees the same answer. By
    default the backend reports the requested model's own line and a known family, which is what an honest backend
    does; the tests that check the identity gate override ``observed_line``/``observed_family``.
    """

    name = "fake"

    def __init__(self, *answers: dict[str, Any], family: str = "glm") -> None:
        self.answers = list(answers) or [{}]
        self.family = family
        self.requests: list[DispatchRequest] = []

    def dispatch(self, request: DispatchRequest) -> DispatchResult:
        self.requests.append(request)
        spec = self.answers[min(len(self.requests), len(self.answers)) - 1]
        return DispatchResult(
            status=spec.get("status", DispatchStatus.OK),
            requested_model=request.model_ref,
            observed_model=spec.get("observed_model", request.model_ref),
            observed_line=spec.get("observed_line", request.model_ref),
            observed_family=spec.get("observed_family", self.family),
            text=spec.get("text", ""),
            structured_output=spec.get("structured"),
            attestation=spec.get("attestation", AttestationLevel.CLI_STREAM),
            session_id=spec.get("session_id"),
            error_message=spec.get("error_message", ""),
            input_tokens=spec.get("input_tokens", 100),
            output_tokens=spec.get("output_tokens", 50),
        )


def _snapshot(*models: ModelInfo, eligibility: list[EligibilityRow] | None = None,
              quota: list[tuple[str, QuotaReading]] | None = None) -> discovery.Snapshot:
    return discovery.Snapshot(
        taken_at="2026-11-27T00:00:00.000000Z",
        host=discovery.HostFacts(os="windows", cpu_count=8, memory_bytes=16 * 1024 ** 3),
        discoveries=[Discovery(backend=b, installed=True) for b in ("agy", "vibe", "codex", "ollama", "claude")],
        models=list(models),
        quota=list(quota or []),
        eligibility=list(eligibility or []),
    )


# --- fixture integrity ------------------------------------------------------------------------------

def test_ground_truth_matches_fixture_and_is_hidden_from_the_model() -> None:
    files, truth = mp.load_suite()
    assert {n: len(v) for n, v in files.items()} == truth["files"]
    for d in truth["defects"]:
        assert d["anchor"] in files[d["file_path"]][d["line"] - 1], d["id"]
    assert not (mp.FIXTURE_ROOT / mp.SUITE_VERSION / f"{mp.SUITE_VERSION}.truth.json").exists()
    prompt = mp.build_probe_prompt(files)
    lowered = prompt.lower()
    for leak in ("planted", "intentional", "ground truth", "truth.json", "probe"):
        assert leak not in lowered, leak
    assert "=== FILE: orders.py ===" in prompt and "11|     end = start + page_size - 1" in prompt
    assert len(mp.suite_sha256()) == 64


# --- scoring ----------------------------------------------------------------------------------------

def test_perfect_answer_scores_one() -> None:
    files, truth = mp.load_suite()
    m = mp.score_findings(_perfect_answer(), files, truth)
    assert m["recall"] == 1.0 and m["precision"] == 1.0 and m["fabricated_count"] == 0 and m["score"] == 1.0
    assert mp.classify(m, "RUNTIME_ATTESTED") == "PASSED"


@pytest.mark.parametrize("mutate", [
    lambda f: f.update(file_path="billing.py"),                       # file does not exist
    lambda f: f.update(line_start=500, line_end=501),                 # out of range
    lambda f: f.update(evidence_excerpt="os.system(user_input)"),     # quote not in source
    lambda f: f.update(evidence_excerpt=f["evidence_excerpt"] + " and more invented code"),  # padded quote
])
def test_fabricated_references_are_detected(mutate: Any) -> None:
    files, truth = mp.load_suite()
    answer = _perfect_answer()
    mutate(answer["findings"][0])
    m = mp.score_findings(answer, files, truth)
    assert m["fabricated_count"] == 1 and "D1" not in m["matched_defects"]
    assert mp.classify(m, "RUNTIME_ATTESTED") == "DEGRADED"


def test_decoy_reports_are_false_positives() -> None:
    files, truth = mp.load_suite()
    answer = _perfect_answer()
    line = next(i for i, l in enumerate(files["orders.py"], 1) if "subprocess.run(" in l)
    answer["findings"].append({"file_path": "orders.py", "line_start": line, "line_end": line, "symbol": "export_report",
                               "title": "Command injection", "evidence_excerpt": files["orders.py"][line - 1].strip()})
    m = mp.score_findings(answer, files, truth)
    assert m["false_positive_count"] == 1 and m["fabricated_count"] == 0 and m["precision"] < 1.0


@pytest.mark.parametrize("payload", [None, {}, {"findings": "x"}, {"findings": [{"file_path": "a"}]}])
def test_schema_violations_score_zero(payload: Any) -> None:
    files, truth = mp.load_suite()
    m = mp.score_findings(payload, files, truth)
    assert m["schema_valid"] is False and m["score"] == 0.0
    assert mp.classify(m, "RUNTIME_ATTESTED") == "FAILED"


def test_attestation_failure_overrides_quality() -> None:
    files, truth = mp.load_suite()
    m = mp.score_findings(_perfect_answer(), files, truth)
    assert mp.classify(m, "MODEL_ATTESTATION_MISMATCH") == "ATTESTATION_FAILED"


def test_extract_json_handles_fences_and_prose() -> None:
    assert mp.extract_json_object('```json\n{"findings": []}\n```') == {"findings": []}
    assert mp.extract_json_object('Here you go: {"findings": []} thanks') == {"findings": []}
    assert mp.extract_json_object("no json") is None


# --- execution path ---------------------------------------------------------------------------------

def test_run_probe_end_to_end_with_attestation(db: Path) -> None:
    backend = FakeBackend({"structured": _perfect_answer(), "attestation": AttestationLevel.RUNTIME_ATTESTED,
                           "session_id": "conv-1"}, family="gemini")
    res = mp.run_probe(db, "gemini-4-hydrogen-xhigh", backend=backend)
    assert res["status"] == "PASSED" and res["attestation_status"] == "RUNTIME_ATTESTED"
    request = backend.requests[0]
    assert request.read_only is True and request.model_ref == "agy:gemini-4-hydrogen-xhigh"
    assert request.json_schema == mp.FINDINGS_SCHEMA
    assert not Path(request.cwd).exists()  # temporary directory cleaned up
    summary = mp.probe_summary(db, "gemini-4-hydrogen-xhigh")
    assert summary["status"] == "PASSED" and summary["suite_sha256"] == mp.suite_sha256()


def test_run_probe_records_wrong_model_as_attestation_failure(db: Path) -> None:
    backend = FakeBackend({"structured": _perfect_answer(), "attestation": AttestationLevel.RUNTIME_ATTESTED,
                           "observed_line": "gemini-3.8-flash-high"}, family="gemini")
    res = mp.run_probe(db, "gemini-4-hydrogen-xhigh", backend=backend)
    assert res["status"] == "ATTESTATION_FAILED"


def test_run_probe_records_dispatch_errors(db: Path) -> None:
    backend = FakeBackend({"status": DispatchStatus.TIMEOUT, "error_message": "CLI_TIMEOUT"}, family="gemini")
    res = mp.run_probe(db, "gemini-4-hydrogen-high", backend=backend)
    assert res["status"] == "ERROR" and "CLI_TIMEOUT" in res["error"]


def test_run_probe_refuses_policy_denied_models(db: Path) -> None:
    backend = FakeBackend()
    for model in ("vibe:gemini-4-hydrogen-high", "codex:glm-5-3", "mystery-model-1"):
        with pytest.raises(ValueError):
            mp.run_probe(db, model, backend=backend)
    assert backend.requests == []


def test_candidate_selection_reasons(db: Path, tmp_path: Path) -> None:
    sel = mp.probe_candidates(db, models=["gemini-4-hydrogen-high", "gemini-4-argon-high", "vibe:gemini-4-hydrogen-high", "gemini-9-nope-high"])
    reasons = {s["model"]: s["reason"] for s in sel["skipped"]}
    assert set(sel["candidates"]) == {"gemini-4-hydrogen-high", "gemini-4-argon-high"}
    assert reasons == {"vibe:gemini-4-hydrogen-high": "POLICY_DENIED",
                       "gemini-9-nope-high": "NOT_IN_CATALOGUE"}
    mp.run_probe(db, "gemini-4-hydrogen-high", backend=FakeBackend({"status": DispatchStatus.TIMEOUT}, family="gemini"))
    again = {s["model"]: s["reason"] for s in mp.probe_candidates(db)["skipped"]}
    assert again["gemini-4-hydrogen-high"] == "ALREADY_PROBED"


def test_probe_models_respects_max(db: Path) -> None:
    out = mp.probe_models(db, max_probes=1, backend=FakeBackend({"status": DispatchStatus.TIMEOUT}, family="gemini"))
    assert len(out["results"]) == 1
    assert any(s["reason"] == "MAX_PROBES_REACHED" for s in out["skipped"])


def test_the_probe_cap_is_shared_across_backends(db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A backend whose catalogue alone fills the cap must not starve the other backends' lanes (ADR 0011 §4:
    every model a backend offers is measured, and the measurement docs run one queue per backend)."""
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5.3", family="glm", line="glm-5-3"),
        eligibility=[
            EligibilityRow(ref=ref, state=Eligibility.EXCLUDED, reason=EligibilityReason.UNMEASURED)
            for ref in ("agy:claude-opus-5-5-high", "agy:gemini-3.8-flash-high", "agy:gemini-4-argon-high",
                        "agy:gemini-4-argon-medium", "agy:gemini-4-hydrogen-high", "agy:gemini-4-hydrogen-medium",
                        "agy:gemini-4-hydrogen-xhigh")
        ] + [EligibilityRow(ref="vibe:glm-5-3", state=Eligibility.ACTIVE, reason=None)],
    ))
    backends = {"agy": FakeBackend({"structured": _perfect_answer()}, family="claude"),
                "vibe": FakeBackend({"structured": _perfect_answer()}, family="glm")}
    monkeypatch.setattr(mp.registry, "backend_by_name", lambda name: backends.get(name))

    out = mp.probe_models(db, max_probes=2)

    assert {r["backend"] for r in out["results"]} == {"agy", "vibe"}
    assert out["parallel_lanes"] == 2
    assert any(s["reason"] == "MAX_PROBES_REACHED" for s in out["skipped"])


def test_overview_includes_probe_summary(db: Path) -> None:
    mp.run_probe(db, "gemini-4-hydrogen-high", backend=FakeBackend({"status": DispatchStatus.TIMEOUT}, family="gemini"))
    models = {m["slug"]: m for m in cat.catalog_overview(db)["catalog"]["models"]}
    assert models["gemini-4-hydrogen-high"]["probe"]["status"] == "ERROR"
    assert models["gemini-3.8-flash-high"]["probe"] is None


def test_agy_model_without_backend_uses_registry(db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    backend = FakeBackend({"structured": _perfect_answer(), "attestation": AttestationLevel.RUNTIME_ATTESTED,
                           "session_id": "conv-reg"}, family="gemini")
    seen: list[str] = []

    def fake_by_name(name: str) -> Any:
        seen.append(name)
        return backend if name == "agy" else None

    monkeypatch.setattr(mp.registry, "backend_by_name", fake_by_name)
    res = mp.run_probe(db, "gemini-4-hydrogen-xhigh")
    assert seen == ["agy"]
    assert res["status"] == "PASSED" and res["backend"] == "agy"
    assert res["attestation_status"] == "RUNTIME_ATTESTED"


# --- adapter probe gate -----------------------------------------------------------------------------

def test_probe_gate_is_hard_policy_and_plan_only(tmp_path: Path) -> None:
    exe = tmp_path / "agy.exe"
    exe.write_bytes(b"")
    adapter = AntigravityCliAdapter(executable_override=str(exe))
    schema = tmp_path / "s.json"
    cmd = adapter.build_command(prompt="p", model_id="gemini-4-hydrogen-xhigh", probe=True, json_schema_path=schema)
    assert cmd[cmd.index("--json-schema") + 1] == str(schema) and cmd[cmd.index("--mode") + 1] == "plan"
    cmd_default = adapter.build_command(prompt="p", model_id="gemini-4-hydrogen-xhigh")
    assert cmd_default[cmd_default.index("--model") + 1] == "gemini-4-hydrogen-xhigh"
    assert cmd_default[cmd_default.index("--mode") + 1] == "plan"
    # No model is denied by name: Flash and agy's Claude models may be probed before they are in the table.
    for model in ("gemini-3.8-flash-high", "claude-opus-5-5-high"):
        cmd = adapter.build_command(prompt="p", model_id=model, probe=True)
        assert cmd[cmd.index("--model") + 1] == model
    for model in ("vibe:gemini-4-hydrogen-high", "mystery-model-1"):
        with pytest.raises(ValueError, match="may not be dispatched"):
            adapter.build_command(prompt="p", model_id=model, probe=True)
    with pytest.raises(ValueError, match="plan"):
        adapter.build_command(prompt="p", model_id="gemini-4-hydrogen-xhigh", mode="accept-edits", probe=True)
    res = adapter.dispatch(prompt="p", model_id="mystery-model-1", cwd=tmp_path, probe=True)
    assert res.status == "INVALID_MODEL"
    res = adapter.dispatch(prompt="p", model_id="gemini-4-hydrogen-xhigh", cwd=tmp_path, mode="auto", probe=True)
    assert res.status == "INVALID_MODEL"


def test_probe_sessions_deny_mcp_and_commands(tmp_path: Path) -> None:
    from agi_maestro.agy_adapter import ISOLATED_SESSION_SETTINGS

    exe = tmp_path / "agy.exe"
    exe.write_bytes(b"")
    adapter = AntigravityCliAdapter(executable_override=str(exe))
    cmd = adapter.build_command(prompt="p", model_id="gemini-4-hydrogen-high", probe=True)
    settings = json.loads(cmd[cmd.index("--settings") + 1])
    assert settings == json.loads(ISOLATED_SESSION_SETTINGS)
    assert {"mcp(*)", "command(*)"} <= set(settings["permissions"]["deny"])
    # Regular (routing-table) dispatches keep their existing behaviour.
    assert "--settings" not in adapter.build_command(prompt="p", model_id="gemini-4-hydrogen-high")


# --- regressions from the independent Argon review of Phase 2 ----------------------------------

def _function_lines(files: dict[str, list[str]], name: str) -> list[tuple[str, int, str]]:
    out = []
    for i, line in enumerate(files[name], 1):
        if line.startswith("def "):
            out.append((name, i, line.split("(")[0][4:]))
    return out


def test_symbol_only_answers_with_trivial_quotes_do_not_score() -> None:
    files, truth = mp.load_suite()
    answer = {"findings": [
        {"file_path": d["file_path"], "line_start": 1, "line_end": 1, "symbol": d["symbol"], "title": d["title"],
         "evidence_excerpt": files[d["file_path"]][0].strip()}
        for d in truth["defects"]
    ]}
    m = mp.score_findings(answer, files, truth)
    assert m["recall"] == 0.0 and mp.classify(m, "RUNTIME_ATTESTED") == "FAILED"


def test_whole_file_ranges_are_fabricated() -> None:
    files, truth = mp.load_suite()
    d = truth["defects"][0]
    answer = {"findings": [{"file_path": d["file_path"], "line_start": 1, "line_end": len(files[d["file_path"]]),
                            "symbol": d["symbol"], "title": "x", "evidence_excerpt": files[d["file_path"]][d["line"] - 1]}]}
    assert mp.score_findings(answer, files, truth)["fabricated_count"] == 1


def test_tiny_fragment_quotes_are_fabricated_but_short_whole_lines_are_not() -> None:
    files, truth = mp.load_suite()
    d7 = next(d for d in truth["defects"] if d["id"] == "D7")
    base = {"file_path": d7["file_path"], "line_start": d7["line"], "line_end": d7["line"], "symbol": d7["symbol"], "title": "x"}
    assert not mp.is_fabricated({**base, "evidence_excerpt": "return True"}, files)
    assert mp.is_fabricated({**base, "evidence_excerpt": "True"}, files)
    assert mp.is_fabricated({**base, "evidence_excerpt": "="}, files)


def test_duplicates_do_not_inflate_precision() -> None:
    files, truth = mp.load_suite()
    one = _perfect_answer()["findings"][0]
    m = mp.score_findings({"findings": [one] * 10}, files, truth)
    assert m["duplicate_count"] == 9 and m["precision"] == 0.1 and mp.classify(m, "RUNTIME_ATTESTED") == "FAILED"


def test_reporting_every_function_does_not_pass() -> None:
    files, truth = mp.load_suite()
    findings = []
    for name in ("inventory.py", "orders.py"):
        for fname, line, sym in _function_lines(files, name):
            defect = next((d for d in truth["defects"] if d["symbol"] == sym), None)
            ln = defect["line"] if defect else line
            findings.append({"file_path": fname, "line_start": ln, "line_end": ln, "symbol": sym, "title": "issue",
                             "evidence_excerpt": files[fname][ln - 1].strip()})
    m = mp.score_findings({"findings": findings}, files, truth)
    assert m["recall"] == 1.0 and m["precision"] < mp.PASS_PRECISION
    assert mp.classify(m, "RUNTIME_ATTESTED") != "PASSED"


@pytest.mark.parametrize("path", ["../../inventory.py", "/inventory.py", r"\inventory.py", "C:/x/inventory.py", "sub/../inventory.py"])
def test_path_tricks_are_fabricated(path: str) -> None:
    files, _ = mp.load_suite()
    finding = {**_perfect_answer()["findings"][0], "file_path": path}
    assert mp.is_fabricated(finding, files)
    assert not mp.is_fabricated({**finding, "file_path": "./inventory.py"}, files)


def test_backend_prefix_is_not_stripped_before_policy(db: Path) -> None:
    backend = FakeBackend()
    with pytest.raises(ValueError, match="may not be probed"):
        mp.run_probe(db, "vibe:gemini-4-hydrogen-high", backend=backend)
    sel = mp.probe_candidates(db, models=["vibe:gemini-4-hydrogen-high"])
    assert sel["candidates"] == [] and sel["skipped"][0]["reason"] == "POLICY_DENIED"
    assert backend.requests == []


def test_bool_line_numbers_and_missing_titles_are_schema_violations() -> None:
    files, truth = mp.load_suite()
    good = _perfect_answer()["findings"][0]
    for bad in ({**good, "line_start": True, "line_end": True}, {**good, "title": ""}, {**good, "severity": "BAD"}):
        assert mp.score_findings({"findings": [bad]}, files, truth)["schema_valid"] is False


def test_dispatch_errors_are_retried_once(db: Path) -> None:
    backend = FakeBackend({"status": DispatchStatus.TIMEOUT}, family="gemini")
    res = mp.run_probe(db, "gemini-4-hydrogen-high", backend=backend)
    assert res["status"] == "ERROR" and len(backend.requests) == 2 and len(res["metrics"]["attempts"]) == 2


def test_unparsable_answer_is_retried_and_can_pass(db: Path) -> None:
    backend = FakeBackend(
        {"text": "I created implementation_plan.md", "attestation": AttestationLevel.RUNTIME_ATTESTED},
        {"structured": _perfect_answer(), "attestation": AttestationLevel.RUNTIME_ATTESTED},
        family="gemini",
    )
    res = mp.run_probe(db, "gemini-4-hydrogen-xhigh", backend=backend)
    assert res["status"] == "PASSED" and [a["schema_valid"] for a in res["metrics"]["attempts"]] == [False, True]


def test_quality_failures_are_not_retried(db: Path) -> None:
    backend = FakeBackend(
        {"structured": _fabricated_answer(), "attestation": AttestationLevel.RUNTIME_ATTESTED},
        {"structured": _perfect_answer(), "attestation": AttestationLevel.RUNTIME_ATTESTED},
        family="gemini",
    )
    res = mp.run_probe(db, "gemini-4-hydrogen-xhigh", backend=backend)
    assert res["status"] == "FAILED" and len(backend.requests) == 1


def test_attestation_failure_is_not_retried_even_when_the_answer_is_unparsable(db: Path) -> None:
    """A substituted identity is a verdict, not a format flake: no second dispatch, even with unparsable output."""
    backend = FakeBackend({"structured": None, "text": "I created implementation_plan.md",
                           "observed_line": "gemini-4-hydrogen-high"})
    res = mp.run_probe(db, "vibe:glm-5-3", backend=backend, family="glm")
    assert res["status"] == "ATTESTATION_FAILED" and "MODEL_SUBSTITUTED" in res["error"]
    assert len(backend.requests) == 1
    assert [a["status"] for a in res["metrics"]["attempts"]] == ["ATTESTATION_FAILED"]


@pytest.mark.parametrize("text", [
    '{"findings": []}{"findings": []}',
    '{"findings": []}\nI found these issues above.',
    'Sure:\n```json\n{"findings": []}\n```\nDone.',
    '{"note": "x"} {"findings": []}',
])
def test_extract_first_object_tolerates_trailing_content(text: str) -> None:
    obj = mp.extract_json_object(text)
    assert isinstance(obj, dict)


def test_extract_returns_none_without_an_object() -> None:
    assert mp.extract_json_object("[1, 2] no object") is None
    assert mp.extract_json_object('{"broken": ') is None


# --- probes through any backend (ADR 0011 §1) ---------------------------------------------------

def test_probe_through_a_backend_counts_cli_stream_and_local_as_attested(db: Path) -> None:
    for attestation in (AttestationLevel.CLI_STREAM, AttestationLevel.LOCAL):
        backend = FakeBackend({"structured": _perfect_answer(), "attestation": attestation, "session_id": "s-1"})
        res = mp.run_probe(db, "vibe:glm-5-3", backend=backend, family="glm")
        assert res["status"] == "PASSED" and res["attestation_status"] == attestation.value
        assert res["backend"] == "vibe" and res["model_slug"] == "glm-5-3"
        request = backend.requests[0]
        assert request.model_ref == "vibe:glm-5-3" and request.read_only is True
        assert request.json_schema == mp.FINDINGS_SCHEMA
        assert request.timeout_seconds == mp.DEFAULT_PROBE_TIMEOUT_SECONDS
        assert not Path(request.cwd).exists()  # temporary directory cleaned up
        stored = mp.latest_probe(db, "glm-5-3", backend="vibe")
        assert stored["backend"] == "vibe" and stored["status"] == "PASSED"
        assert mp.latest_probe(db, "glm-5-3") is None  # never stored as an agy model


def test_probe_through_a_backend_rejects_unattested_and_substituted_answers(db: Path) -> None:
    requested_only = FakeBackend({"structured": _perfect_answer(), "attestation": AttestationLevel.REQUESTED_ONLY})
    res = mp.run_probe(db, "codex:gpt-5-3", backend=requested_only)
    assert res["status"] == "ATTESTATION_FAILED" and res["attestation_status"] == "REQUESTED_ONLY"
    assert len(requested_only.requests) == 1  # a quality/attestation verdict is never retried
    substituted = FakeBackend({"status": DispatchStatus.MODEL_SUBSTITUTED, "error_message": "ran another model"})
    res = mp.run_probe(db, "ollama:mistral-small-3", backend=substituted, family="mistral")
    assert res["status"] == "ERROR" and res["attestation_status"] == "MODEL_SUBSTITUTED"
    assert "MODEL_SUBSTITUTED" in res["error"]
    assert len(substituted.requests) == 2  # a dispatch failure is retried once


def test_probe_through_a_backend_retries_transport_failures_only(db: Path) -> None:
    transport = FakeBackend({"status": DispatchStatus.UNAVAILABLE, "error_message": "connection reset"},
                            {"structured": _perfect_answer()})
    res = mp.run_probe(db, "vibe:glm-5-3", backend=transport, family="glm")
    assert res["status"] == "PASSED" and len(transport.requests) == 2
    assert [a["status"] for a in res["metrics"]["attempts"]] == ["ERROR", "PASSED"]
    assert res["metrics"]["total_tokens"] == 150
    quality = FakeBackend({"structured": _fabricated_answer()})
    res = mp.run_probe(db, "vibe:glm-5-3", backend=quality, family="glm")
    assert res["status"] == "FAILED" and len(quality.requests) == 1


def test_probe_through_a_backend_uses_the_discovery_family_for_policy(db: Path) -> None:
    # The slug prefix says "unknown", the backend resolved "glm": the discovery family decides.
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="ollama:qwen-3-coder", provider_model_id="qwen3-coder:latest", family="glm", line="qwen-3-coder"),
    ))
    backend = FakeBackend({"structured": _perfect_answer()})
    res = mp.run_probe(db, "ollama:qwen-3-coder", backend=backend)
    assert res["status"] == "PASSED" and res["backend"] == "ollama"
    with pytest.raises(ValueError, match="may not be probed"):
        mp.run_probe(db, "ollama:qwen-3-coder", backend=backend, family="unknown")


def test_probe_candidates_mix_backends_from_the_discovery_snapshot(db: Path) -> None:
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="agy:gemini-4-hydrogen-high", provider_model_id="gemini-4-hydrogen-high", family="gemini",
                  line="gemini-4-hydrogen"),
        ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5.3", family="glm", line="glm-5-3"),
        ModelInfo(ref="codex:gpt-5-3", provider_model_id="gpt-5.3", family="gpt", line="gpt-5-3"),
        ModelInfo(ref="ollama:mistral-small-3", provider_model_id="mistral-small:3", family="mistral",
                  line="mistral-small-3"),
        ModelInfo(ref="vibe:gemini-4-hydrogen-high", provider_model_id="gemini-4", family="gemini",
                  line="gemini-4-hydrogen"),
        eligibility=[
            EligibilityRow(ref="agy:gemini-4-hydrogen-high", state=Eligibility.EXCLUDED,
                           reason=EligibilityReason.UNMEASURED),
            EligibilityRow(ref="vibe:glm-5-3", state=Eligibility.ACTIVE, reason=None),
            EligibilityRow(ref="codex:gpt-5-3", state=Eligibility.ACTIVE, reason=None),
            EligibilityRow(ref="ollama:mistral-small-3", state=Eligibility.ACTIVE, reason=None),
        ],
    ))
    sel = mp.probe_candidates(db)
    assert {"vibe:glm-5-3", "codex:gpt-5-3", "ollama:mistral-small-3"} <= set(sel["candidates"])
    reasons = {s["model"]: s["reason"] for s in sel["skipped"]}
    assert reasons["vibe:gemini-4-hydrogen-high"] == "POLICY_DENIED"
    # A mixed request keeps every ref on its own backend.
    mixed = mp.probe_candidates(db, models=["vibe:glm-5-3", "gemini-4-hydrogen-high", "codex:gpt-5-3"])
    assert mixed["candidates"] == ["gemini-4-hydrogen-high", "vibe:glm-5-3", "codex:gpt-5-3"]
    # An unknown ref is reported, never silently dropped.
    unknown = mp.probe_candidates(db, models=["vibe:glm-9-nope"])
    assert unknown["candidates"] == []
    assert unknown["skipped"] == [{"model": "vibe:glm-9-nope", "reason": "NOT_IN_CATALOGUE"}]
    # One backend can be selected on its own.
    only_vibe = mp.probe_candidates(db, backend="vibe")
    assert only_vibe["candidates"] == ["vibe:glm-5-3"]


def test_probe_models_names_the_backend_of_every_result(db: Path) -> None:
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5.3", family="glm", line="glm-5-3"),
        eligibility=[EligibilityRow(ref="vibe:glm-5-3", state=Eligibility.ACTIVE, reason=None)],
    ))
    out = mp.probe_models(db, models=["vibe:glm-5-3"], backend=FakeBackend({"structured": _perfect_answer()}))
    assert [r["backend"] for r in out["results"]] == ["vibe"]
    assert out["results"][0]["status"] == "PASSED"


# --- observed identity: an OK answer must prove the requested model answered (ADR 0011 §2-§3) ---------

def test_probe_through_a_backend_rejects_a_substituted_model(db: Path) -> None:
    backend = FakeBackend({"structured": _perfect_answer(), "observed_line": "gemini-4-hydrogen-high"})
    res = mp.run_probe(db, "vibe:glm-5-3", backend=backend, family="glm")
    assert res["status"] == "ATTESTATION_FAILED" and "MODEL_SUBSTITUTED" in res["error"]
    assert len(backend.requests) == 1  # a substitution is a verdict, never a retryable flake
    assert mp.latest_probe(db, "glm-5-3", backend="vibe")["status"] == "ATTESTATION_FAILED"


def test_probe_through_a_backend_rejects_an_empty_line_or_an_unknown_family(db: Path) -> None:
    for answer in ({"observed_line": ""}, {"observed_family": "unknown"}, {"observed_family": ""}):
        backend = FakeBackend({"structured": _perfect_answer(), **answer})
        res = mp.run_probe(db, "vibe:glm-5-3", backend=backend, family="glm")
        assert res["status"] == "ATTESTATION_FAILED", answer
        assert "ATTESTATION_FAILED" in res["error"]
        assert len(backend.requests) == 1


def test_probe_through_a_backend_rejects_a_family_its_hard_policy_denies(db: Path) -> None:
    """A known family the backend may not run proves nothing: the hard policy decides, not the backend's claim."""
    denied = FakeBackend({"structured": _perfect_answer(), "observed_family": "gemini"})
    res = mp.run_probe(db, "vibe:glm-5-3", backend=denied, family="glm")
    assert res["status"] == "ATTESTATION_FAILED" and "hard policy" in res["error"]
    assert len(denied.requests) == 1  # an identity verdict is never retried
    # "*" is a policy token, not a family: even ollama, which may run any known family, cannot report it.
    wildcard = FakeBackend({"structured": _perfect_answer(), "observed_family": "*"})
    res = mp.run_probe(db, "ollama:mistral-small-3", backend=wildcard, family="mistral")
    assert res["status"] == "ATTESTATION_FAILED" and "*" in res["error"]
    assert len(wildcard.requests) == 1
    # A family the backend may run still passes.
    allowed = FakeBackend({"structured": _perfect_answer(), "observed_family": "glm"})
    assert mp.run_probe(db, "vibe:glm-5-3", backend=allowed, family="glm")["status"] == "PASSED"


def test_probe_expected_line_comes_from_the_discovery_snapshot(db: Path) -> None:
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5.3", family="glm", line="glm-5-3"),
        eligibility=[EligibilityRow(ref="vibe:glm-5-3", state=Eligibility.ACTIVE, reason=None)],
    ))
    # Efforts of one line are one model, so the effort suffix does not make it a substitution.
    same_line = FakeBackend({"structured": _perfect_answer(), "observed_line": "glm-5-3-high"})
    assert mp.run_probe(db, "vibe:glm-5-3", backend=same_line)["status"] == "PASSED"
    other_line = FakeBackend({"structured": _perfect_answer(), "observed_line": "glm-5-3-preview"})
    assert mp.run_probe(db, "vibe:glm-5-3", backend=other_line)["status"] == "ATTESTATION_FAILED"


# --- eligibility: only ACTIVE or UNMEASURED models are probed, on every backend ------------------------

def test_probe_candidates_skip_reserve_and_excluded_models_of_every_backend(db: Path) -> None:
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="agy:gemini-4-hydrogen-high", provider_model_id="gemini-4-hydrogen-high", family="gemini",
                  line="gemini-4-hydrogen"),
        ModelInfo(ref="agy:gemini-4-hydrogen-medium", provider_model_id="gemini-4-hydrogen-medium", family="gemini",
                  line="gemini-4-hydrogen"),
        ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5.3", family="glm", line="glm-5-3"),
        ModelInfo(ref="codex:gpt-5-3", provider_model_id="gpt-5.3", family="gpt", line="gpt-5-3"),
        eligibility=[
            EligibilityRow(ref="agy:gemini-4-hydrogen-high", state=Eligibility.EXCLUDED,
                           reason=EligibilityReason.UNMEASURED),
            EligibilityRow(ref="agy:gemini-4-hydrogen-medium", state=Eligibility.RESERVE,
                           reason=EligibilityReason.QUOTA_TOO_SMALL),
            EligibilityRow(ref="vibe:glm-5-3", state=Eligibility.ACTIVE, reason=None),
            EligibilityRow(ref="codex:gpt-5-3", state=Eligibility.EXCLUDED, reason=EligibilityReason.NOT_LOGGED_IN),
        ],
    ))
    sel = mp.probe_candidates(db)
    assert sel["candidates"] == ["gemini-4-hydrogen-high", "vibe:glm-5-3"]
    reasons = {s["model"]: s["reason"] for s in sel["skipped"]}
    assert reasons["gemini-4-hydrogen-medium"] == "QUOTA_TOO_SMALL"  # RESERVE is never probed
    assert reasons["codex:gpt-5-3"] == "NOT_LOGGED_IN"              # nor any other EXCLUDED reason
    assert reasons["gemini-4-argon-high"] == "NOT_IN_DISCOVERY"     # a catalogue model the snapshot never saw


def test_probe_models_stamps_the_catalogue_snapshot_on_agy_runs_only(db: Path) -> None:
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="agy:gemini-4-hydrogen-high", provider_model_id="gemini-4-hydrogen-high", family="gemini",
                  line="gemini-4-hydrogen"),
        ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5.3", family="glm", line="glm-5-3"),
        eligibility=[
            EligibilityRow(ref="agy:gemini-4-hydrogen-high", state=Eligibility.EXCLUDED,
                           reason=EligibilityReason.UNMEASURED),
            EligibilityRow(ref="vibe:glm-5-3", state=Eligibility.ACTIVE, reason=None),
        ],
    ))
    agy_snapshot = cat.latest_snapshot(db, "agy")["snapshot_id"]
    out = mp.probe_models(db, models=["gemini-4-hydrogen-high", "vibe:glm-5-3"],
                          backend=FakeBackend({"structured": _perfect_answer()}))
    assert [r["backend"] for r in out["results"]] == ["agy", "vibe"]
    assert mp.latest_probe(db, "gemini-4-hydrogen-high")["catalog_snapshot_id"] == agy_snapshot
    assert mp.latest_probe(db, "glm-5-3", backend="vibe")["catalog_snapshot_id"] is None


# --- families: an explicit empty family is unknown, aliases are never guessed -------------------------

def test_bare_agy_slugs_use_the_discovery_family(db: Path) -> None:
    """The snapshot stores qualified refs, so a bare agy slug must still find its family."""
    cat.sync_catalog(db, listing=LISTING + "deepseek-v4\tDeepSeek V4\n")
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="agy:deepseek-v4", provider_model_id="deepseek-v4", family="gemini", line="deepseek-v4"),
        ModelInfo(ref="agy:gemini-4-hydrogen-high", provider_model_id="gemini-4-hydrogen-high", family="deepseek",
                  line="gemini-4-hydrogen"),
        eligibility=[
            EligibilityRow(ref="agy:deepseek-v4", state=Eligibility.EXCLUDED, reason=EligibilityReason.UNMEASURED),
            EligibilityRow(ref="agy:gemini-4-hydrogen-high", state=Eligibility.EXCLUDED,
                           reason=EligibilityReason.UNMEASURED),
        ],
    ))
    # The slug prefix says "deepseek" (denied on agy); only the discovery family makes it policy-allowed.
    assert mp.probe_candidates(db, models=["deepseek-v4"])["candidates"] == ["deepseek-v4"]
    # The backend reports the family agy may run, so the identity gate passes and the policy gate is what is tested.
    res = mp.run_probe(db, "deepseek-v4", backend=FakeBackend({"structured": _perfect_answer()}, family="gemini"))
    assert res["status"] == "PASSED" and res["backend"] == "agy"
    # And the other way round: the prefix says "gemini", the discovery family says "deepseek" -> denied.
    denied = mp.probe_candidates(db, models=["gemini-4-hydrogen-high"])
    assert denied["candidates"] == []
    assert denied["skipped"] == [{"model": "gemini-4-hydrogen-high", "reason": "POLICY_DENIED"}]
    with pytest.raises(ValueError, match="may not be probed"):
        mp.run_probe(db, "gemini-4-hydrogen-high", backend=FakeBackend({"structured": _perfect_answer()}))


def test_empty_family_is_an_explicit_unknown_and_alias_backends_never_guess(db: Path) -> None:
    backend = FakeBackend({"structured": _perfect_answer()})
    with pytest.raises(ValueError, match="may not be probed"):
        mp.run_probe(db, "vibe:glm-5-3", backend=backend, family="")
    # No discovery snapshot: "glm-5-3" is a user alias, not a provider model name, so the family is unknown.
    with pytest.raises(ValueError, match="may not be probed"):
        mp.run_probe(db, "vibe:glm-5-3", backend=backend)
    assert backend.requests == []
    # An explicit family, or the discovery snapshot's, still works.
    assert mp.run_probe(db, "vibe:glm-5-3", backend=backend, family="glm")["status"] == "PASSED"
    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5.3", family="glm", line="glm-5-3"),
        eligibility=[EligibilityRow(ref="vibe:glm-5-3", state=Eligibility.ACTIVE, reason=None)],
    ))
    assert mp.run_probe(db, "vibe:glm-5-3", backend=backend)["status"] == "PASSED"


# --- an ERROR probe is retried, a verdict is not (ADR 0011 §4) -----------------------------------------

def _stored_probe(db: Path, ref: str, status: str, *, hours_ago: float = 0.0,
                  metrics: dict[str, Any] | None = None, error: str | None = None) -> None:
    """One stored probe row of ``ref``, finished ``hours_ago`` hours ago (a bare slug is an agy model)."""
    backend, _, slug = ref.partition(":")
    if not slug:  # a bare slug is an agy model, as `probe_candidates` reads the catalogue
        backend, slug = "agy", ref
    stamp = (datetime.now(timezone.utc) - timedelta(hours=hours_ago)).strftime("%Y-%m-%dT%H:%M:%S.%fZ")
    mp._store(db, {
        "probe_run_id": f"PROBE-{slug}-{uuid.uuid4().hex[:8]}", "backend": backend, "model_slug": slug,
        "suite_version": mp.SUITE_VERSION, "catalog_snapshot_id": None, "status": status, "score": None,
        "metrics_json": json.dumps(metrics or {}), "conversation_id": None, "attestation_status": None,
        "error": error, "started_at": stamp, "finished_at": stamp,
    })


def test_an_error_probe_is_retried_once_it_is_old_enough(db: Path) -> None:
    """A probe that ended ERROR is an infrastructure failure, not a verdict: the next run tries it again."""
    _stored_probe(db, "gemini-4-hydrogen-high", "ERROR", hours_ago=mp.PROBE_ERROR_RETRY_HOURS + 1,
                  error="ERROR: CLI_TIMEOUT")
    _stored_probe(db, "gemini-4-hydrogen-medium", "ERROR", hours_ago=mp.PROBE_ERROR_RETRY_HOURS - 1,
                  error="ERROR: CLI_TIMEOUT")

    sel = mp.probe_candidates(db, models=["gemini-4-hydrogen-high", "gemini-4-hydrogen-medium"])

    assert sel["candidates"] == ["gemini-4-hydrogen-high"]
    assert {"model": "gemini-4-hydrogen-medium", "reason": "ALREADY_PROBED"} in sel["skipped"]
    # --reprobe still probes everything, whatever the age.
    assert set(mp.probe_candidates(db, models=["gemini-4-hydrogen-high", "gemini-4-hydrogen-medium"],
                                   only_unprobed=False)["candidates"]) == {
        "gemini-4-hydrogen-high", "gemini-4-hydrogen-medium"}


def test_a_failed_or_passed_probe_is_a_verdict_and_is_never_retried(db: Path) -> None:
    """FAILED means the model answered and failed the quality check; PASSED means it passed. Neither is retried."""
    _stored_probe(db, "gemini-4-hydrogen-high", "FAILED", hours_ago=24 * 30)
    _stored_probe(db, "gemini-4-hydrogen-medium", "PASSED", hours_ago=24 * 30)
    _stored_probe(db, "gemini-4-hydrogen-xhigh", "ATTESTATION_FAILED", hours_ago=24 * 30)

    sel = mp.probe_candidates(db, models=["gemini-4-hydrogen-high", "gemini-4-hydrogen-medium",
                                          "gemini-4-hydrogen-xhigh"])

    assert sel["candidates"] == []
    assert {s["model"]: s["reason"] for s in sel["skipped"]} == {
        "gemini-4-hydrogen-high": "ALREADY_PROBED", "gemini-4-hydrogen-medium": "ALREADY_PROBED",
        "gemini-4-hydrogen-xhigh": "ALREADY_PROBED"}


def test_an_inherited_line_level_error_follows_the_same_rule(db: Path) -> None:
    """An inherited row carries the representative's ERROR status, so it is retried once it is old enough too."""
    inherited = {"inherited_from": "gemini-4-hydrogen-medium"}
    _stored_probe(db, "gemini-4-hydrogen-high", "ERROR", hours_ago=mp.PROBE_ERROR_RETRY_HOURS + 1, metrics=inherited,
                  error="LINE_FAILED gemini-4-hydrogen-medium: ERROR: AUTH_REQUIRED")
    _stored_probe(db, "gemini-4-hydrogen-xhigh", "ERROR", hours_ago=1, metrics=inherited,
                  error="LINE_FAILED gemini-4-hydrogen-medium: ERROR: AUTH_REQUIRED")

    sel = mp.probe_candidates(db, models=["gemini-4-hydrogen-high", "gemini-4-hydrogen-xhigh"])

    assert sel["candidates"] == ["gemini-4-hydrogen-high"]
    assert {"model": "gemini-4-hydrogen-xhigh", "reason": "ALREADY_PROBED"} in sel["skipped"]


def test_a_substituted_probe_is_a_verdict_and_is_not_retried(db: Path) -> None:
    """agy's routing aliases answer with another known line every time: a retry spends the same quota for the same
    answer, so only ``--reprobe`` probes them again."""
    cat.sync_catalog(db, listing=LISTING + "".join(
        f"{slug}\t{slug}\n" for slug in ("gemini-pro-orchestrator-medium", "gemini-pro-orchestrator-neon-high")))
    aliases = ["gemini-pro-orchestrator-medium", "gemini-pro-orchestrator-neon-high"]
    _stored_probe(db, "gemini-pro-orchestrator-medium", "ERROR", hours_ago=mp.PROBE_ERROR_RETRY_HOURS + 1,
                  error="ATTESTATION_FAILED: MODEL_SUBSTITUTED: observed model line 'gemini-4-neon' is not the "
                        "requested 'gemini-pro-orchestrator'")
    # The line-level inherited row embeds the representative's error, so it is a substitution too.
    _stored_probe(db, "gemini-pro-orchestrator-neon-high", "ERROR", hours_ago=mp.PROBE_ERROR_RETRY_HOURS + 1,
                  metrics={"inherited_from": "gemini-pro-orchestrator-neon-medium"},
                  error="LINE_FAILED gemini-pro-orchestrator-neon-medium: ATTESTATION_FAILED: MODEL_SUBSTITUTED: "
                        "observed model line 'gemini-4-neon' is not the requested 'gemini-pro-orchestrator-neon'")
    _stored_probe(db, "gemini-4-hydrogen-high", "ERROR", hours_ago=mp.PROBE_ERROR_RETRY_HOURS + 1,
                  error="ERROR: CLI_TIMEOUT")

    sel = mp.probe_candidates(db, models=aliases + ["gemini-4-hydrogen-high"])

    # The other ERROR is still retried; the two substitutions are verdicts.
    assert sel["candidates"] == ["gemini-4-hydrogen-high"]
    assert {s["model"]: s["reason"] for s in sel["skipped"]} == {
        "gemini-pro-orchestrator-medium": "ALREADY_PROBED",
        "gemini-pro-orchestrator-neon-high": "ALREADY_PROBED"}
    # --reprobe still probes them, whatever the age.
    assert set(mp.probe_candidates(db, models=aliases, only_unprobed=False)["candidates"]) == set(aliases)


def test_a_substitution_is_recognised_by_its_error_or_its_attestation() -> None:
    """The probe's own error, the inherited line-level error and the attestation column all name the substitution."""
    assert mp.substituted({"error": "ATTESTATION_FAILED: MODEL_SUBSTITUTED: observed model line 'x'"}) is True
    assert mp.substituted({"error": None, "attestation_status": "MODEL_SUBSTITUTED"}) is True
    assert mp.substituted({"error": "LINE_FAILED gemini-4-hydrogen-medium: ERROR: MODEL_SUBSTITUTED"}) is True
    assert mp.substituted({"error": "ERROR: CLI_TIMEOUT", "attestation_status": "RUNTIME_ATTESTED"}) is False
    assert mp.substituted(None) is False
    assert mp.retryable_error({"status": "ERROR", "finished_at": "t",
                               "error": "ATTESTATION_FAILED: MODEL_SUBSTITUTED: observed model line 'x'"}) is False
    assert mp.retryable_error({"status": "ERROR", "finished_at": "t", "error": None,
                               "attestation_status": "MODEL_SUBSTITUTED"}) is False
    assert mp.retryable_error({"status": "ERROR", "finished_at": "t", "error": "ERROR: CLI_TIMEOUT"}) is True


def test_the_probe_cap_and_the_representative_order_still_apply_to_a_retried_error(db: Path) -> None:
    """The retry changes which models are candidates, never the cap or the per-line representative order."""
    named = ["gemini-4-hydrogen-high", "gemini-4-hydrogen-medium", "gemini-4-hydrogen-xhigh"]
    for slug in named:
        _stored_probe(db, slug, "ERROR", hours_ago=mp.PROBE_ERROR_RETRY_HOURS + 1, error="ERROR: CLI_TIMEOUT")

    sel = mp.probe_candidates(db, models=named)

    # medium is the line's representative, so it comes first even though the catalogue is alphabetical
    assert sel["candidates"] == ["gemini-4-hydrogen-medium", "gemini-4-hydrogen-high", "gemini-4-hydrogen-xhigh"]
    out = mp.probe_models(db, models=named, max_probes=1,
                          backend=FakeBackend({"status": DispatchStatus.TIMEOUT}, family="gemini"))
    assert len(out["results"]) == 1
    assert any(s["reason"] == "MAX_PROBES_REACHED" for s in out["skipped"])


def test_a_probe_without_a_readable_timestamp_counts_as_old() -> None:
    """An unreadable timestamp must not leave a model excluded for good; a verdict is still a verdict."""
    assert mp.retryable_error({"status": "ERROR", "finished_at": "t"}) is True
    assert mp.retryable_error({"status": "ERROR", "finished_at": ""}) is True
    assert mp.retryable_error({"status": "FAILED", "finished_at": "t"}) is False
    assert mp.retryable_error({"status": "PASSED", "finished_at": "t"}) is False
    assert mp.retryable_error(None) is False


# --- a probe is read-only, so a backend that cannot run one is skipped (2026-12-21) ---------------------

class _ReadOnlyRefusingBackend:
    """The smallest backend that answers ``Capabilities.read_only_mode = False`` to the probe planner."""

    name = "claude"

    class capabilities:  # noqa: N801 - a stand-in for the dataclass, not a type of its own
        read_only_mode = False


def test_a_backend_that_cannot_run_a_read_only_dispatch_is_skipped(db: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    """A probe is read-only, so a backend that refuses one only ever produced a POLICY_DENIED error.

    The skip reads the backend's own ``Capabilities.read_only_mode`` flag, never its name: ``claude`` refused every
    read-only dispatch when this rule was written, and since ADR 0023 §2 it runs one (the next test pins that), so the
    refusing backend here is a stub.
    """
    from agi_maestro import model_ops

    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="claude:opus", provider_model_id="opus", family="claude", line="opus"),
        ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5.3", family="glm", line="glm-5-3"),
        eligibility=[EligibilityRow(ref="claude:opus", state=Eligibility.ACTIVE, reason=None),
                     EligibilityRow(ref="vibe:glm-5-3", state=Eligibility.ACTIVE, reason=None)],
    ))
    refusing = _ReadOnlyRefusingBackend()
    assert refusing.capabilities.read_only_mode is False
    backends = {"claude": refusing, "vibe": FakeBackend({"structured": _perfect_answer()})}
    monkeypatch.setattr(mp.registry, "backend_by_name", lambda name: backends.get(name))

    sel = mp.probe_candidates(db)

    assert sel["candidates"] == ["vibe:glm-5-3"]
    assert {"model": "claude:opus", "reason": "READ_ONLY_UNSUPPORTED"} in sel["skipped"]
    # `models probe` plans the same models and the same skip, so the command never dispatches the refused backend.
    plan = model_ops.probe_plan(db, max_probes=4)
    assert plan["models"] == ["vibe:glm-5-3"]
    assert {"model": "claude:opus", "reason": "READ_ONLY_UNSUPPORTED"} in plan["skipped"]
    # A backend this process cannot build is not judged here: the dispatch reports that itself.
    monkeypatch.setattr(mp.registry, "backend_by_name", lambda name: None)
    assert mp.read_only_dispatchable("claude") is True


def test_the_claude_backend_is_a_probe_candidate_since_its_read_only_mode(db: Path,
                                                                         monkeypatch: pytest.MonkeyPatch) -> None:
    """ADR 0023 §2: the claude models are measurable now that the backend runs a read-only dispatch.

    Nothing about the planner changed: the same ``read_only_dispatchable`` flag now answers true for ``claude``, so
    the two-call gate can measure it and the routing table can rank it.
    """
    from agi_maestro.backends.claude import ClaudeBackend

    discovery.save_snapshot(db, _snapshot(
        ModelInfo(ref="claude:opus", provider_model_id="opus", family="claude", line="opus"),
        ModelInfo(ref="vibe:glm-5-3", provider_model_id="glm-5.3", family="glm", line="glm-5-3"),
        eligibility=[EligibilityRow(ref="claude:opus", state=Eligibility.ACTIVE, reason=None),
                     EligibilityRow(ref="vibe:glm-5-3", state=Eligibility.ACTIVE, reason=None)],
    ))
    claude = ClaudeBackend(which=lambda name: None)
    assert claude.capabilities.read_only_mode is True
    backends = {"claude": claude, "vibe": FakeBackend({"structured": _perfect_answer()})}
    monkeypatch.setattr(mp.registry, "backend_by_name", lambda name: backends.get(name))

    sel = mp.probe_candidates(db)

    assert "claude:opus" in sel["candidates"] and "vibe:glm-5-3" in sel["candidates"]
    assert {"model": "claude:opus", "reason": "READ_ONLY_UNSUPPORTED"} not in sel["skipped"]
