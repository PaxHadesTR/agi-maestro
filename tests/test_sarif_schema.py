"""The SARIF 2.1.0 schema check (ADR 0016 §1).

``jsonschema`` is a dev dependency only: the program itself keeps no dependency, so this module skips when it is not
installed. The bundled schema file is added separately, so the tests skip when it is missing too.
"""

from __future__ import annotations

import json
import sys
from pathlib import Path
from typing import Any

import pytest

jsonschema = pytest.importorskip("jsonschema")

sys.path.insert(0, str(Path(__file__).resolve().parent))

from test_sarif import _default_findings, _seed  # noqa: E402

SCHEMA_PATH = Path(__file__).resolve().parent / "data" / "sarif-schema-2.1.0.json"


def _validator() -> Any:
    """The bundled SARIF 2.1.0 schema, with format checks off (a URI is never fetched, a date never parsed)."""
    if not SCHEMA_PATH.is_file():
        pytest.skip(f"the bundled SARIF schema is missing: {SCHEMA_PATH}")
    schema = json.loads(SCHEMA_PATH.read_text(encoding="utf-8"))
    # The schema names its own draft (draft-04 for SARIF 2.1.0); the validator follows it.
    return jsonschema.validators.validator_for(schema)(schema, format_checker=None)


def _documents(tmp_path: Path) -> dict[str, dict[str, Any]]:
    """The documents the other tests' fixtures build: defects only, with advisories, and the uploaded copy."""
    from agi_maestro import sarif

    findings = _default_findings()
    findings[0].update({"check_id": "SEC-SECRETS", "evidence_class": "E1"})
    findings[1]["lifecycle"] = "DISMISSED"
    db_path = _seed(tmp_path, findings=findings)
    with_advisories = sarif.build_sarif(db_path, "RUN-1", include_advisories=True)
    uploaded, _dropped = sarif.without_repository_scope(with_advisories)
    return {
        "defects": sarif.build_sarif(db_path, "RUN-1"),
        "advisories": with_advisories,
        "uploaded": uploaded,
    }


def _edge_documents(tmp_path: Path) -> dict[str, dict[str, Any]]:
    """The shapes the main fixture does not have: a legacy check, an E3 repro and a repository-level result."""
    from agi_maestro import sarif

    findings = _default_findings()
    findings[0].update(
        {
            "check_id": "LEGACY",
            "evidence_class": "E3",
            "repro_json": json.dumps({"path": "tests/test_repro.py", "hash": "e" * 64, "green": []}),
        }
    )
    # A location without a line range: `physicalLocation` with no `region` is a shape of its own.
    findings[2].update({"file_path": "src/app.py", "line_start": None, "line_end": None})
    db_path = _seed(tmp_path, findings=findings)
    return {"edge": sarif.build_sarif(db_path, "RUN-1", include_advisories=True)}


def _benchmark_document(tmp_path: Path) -> dict[str, dict[str, Any]]:
    """A PERF-BENCH finding: repository-scoped, with the measurement as its evidence (ADR 0017 §3)."""
    from agi_maestro import sarif

    findings = _default_findings()
    findings[2].update(
        {
            "check_id": "PERF-BENCH",
            "category": "performance",
            "evidence_class": "E1",
            "severity": "HIGH",
            "title": "Benchmark parse-document regressed: parse median 12.5 ms vs 10 ms at 1a2b3c4d5e (x1.25)",
            "evidence": "Measured in the container sandbox: `parse-document` (parse) in ms, lower is better.",
            "benchmark_evidence_json": json.dumps(
                {
                    "check_id": "PERF-BENCH",
                    "measurement_id": "M-1",
                    "name": "parse-document",
                    "metric": "parse",
                    "unit": "ms",
                    "direction": "lower",
                    "base_commit": "1a2b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b",
                    "head_commit": "9f8e7d6c5b4a39281706f5e4d3c2b1a09f8e7d6c",
                    "seed": 7,
                    "base_median": 10.0,
                    "head_median": 12.5,
                    "ratio_median": 1.25,
                    "ratio_mad": 0.0,
                    "budget": None,
                    "status": "regression",
                    "reason": "the paired median ratio 1.250 exceeds 1.100",
                    "exclusive": True,
                    "fingerprint": "e" * 32,
                },
                sort_keys=True,
            ),
        }
    )
    db_path = _seed(tmp_path, findings=findings)
    return {"benchmark": sarif.build_sarif(db_path, "RUN-1")}


def test_the_documents_validate_against_the_sarif_schema(tmp_path: Path) -> None:
    validator = _validator()

    for name, document in _documents(tmp_path).items():
        errors = sorted(validator.iter_errors(document), key=lambda error: [str(part) for part in error.path])
        assert errors == [], f"{name}: " + "; ".join(
            f"{'/'.join(str(part) for part in error.path)}: {error.message}" for error in errors
        )


def test_the_benchmark_document_validates_against_the_sarif_schema(tmp_path: Path) -> None:
    validator = _validator()

    for name, document in _benchmark_document(tmp_path / "benchmark").items():
        errors = sorted(validator.iter_errors(document), key=lambda error: [str(part) for part in error.path])
        assert errors == [], f"{name}: " + "; ".join(
            f"{'/'.join(str(part) for part in error.path)}: {error.message}" for error in errors
        )
        result = next(
            one for one in document["runs"][0]["results"] if one["ruleId"] == "PERF-BENCH"
        )
        assert result["properties"]["scope"] == "repository"
        assert "locations" not in result


def test_the_edge_documents_validate_against_the_sarif_schema(tmp_path: Path) -> None:
    validator = _validator()

    for name, document in _edge_documents(tmp_path / "edge").items():
        errors = sorted(validator.iter_errors(document), key=lambda error: [str(part) for part in error.path])
        assert errors == [], f"{name}: " + "; ".join(
            f"{'/'.join(str(part) for part in error.path)}: {error.message}" for error in errors
        )
