"""AGI Maestro — Verification Context Minimization.

Packages only necessary excerpts, lines, symbols, and findings for verification;
never sends full repository or full conversation transcripts.
"""

from __future__ import annotations

import hashlib
from dataclasses import dataclass
from typing import Any, Mapping


DEFAULT_MAX_CONTEXT_BYTES = 64_000


@dataclass(frozen=True)
class MinimizedEvidencePackage:
    """Strictly minimized context for critical verification."""

    finding_fingerprint: str
    title: str
    category: str
    severity: str
    file_path: str | None
    line_range: tuple[int | None, int | None]
    symbol: str | None
    source_excerpt: str
    reproduction_steps: str
    expected_behavior: str
    actual_behavior: str
    primary_reasoning: str
    evidence_gate_outcome: str
    raw_size_bytes: int
    content_hash: str

    def to_prompt_text(self) -> str:
        lines = [
            "# CRITICAL VERIFICATION EVIDENCE PACKAGE",
            f"Finding Fingerprint: {self.finding_fingerprint}",
            f"Title: {self.title}",
            f"Category: {self.category}",
            f"Target File: {self.file_path or 'N/A'}",
            f"Line Range: {self.line_range[0] or 0}-{self.line_range[1] or 0}",
            f"Symbol: {self.symbol or 'N/A'}",
            f"Evidence Gate Outcome: {self.evidence_gate_outcome}",
            "",
            "## Source Excerpt",
            "```",
            self.source_excerpt.strip(),
            "```",
            "",
            "## Primary Auditor Finding & Reasoning",
            self.primary_reasoning.strip(),
            "",
            "## Reproduction Steps",
            self.reproduction_steps.strip(),
            "",
            "## Expected vs Actual Behavior",
            f"Expected: {self.expected_behavior.strip()}",
            f"Actual: {self.actual_behavior.strip()}",
            "",
            "Instructions for Verifier:",
            "Assess this finding independently based on the verified evidence excerpt.",
            "Do not perform unnecessary tool scans or full repository reads.",
        ]
        return "\n".join(lines)


def build_minimized_evidence_package(
    *,
    finding: Mapping[str, Any],
    evidence_gate_status: str = "PASSED",
    max_bytes: int = DEFAULT_MAX_CONTEXT_BYTES,
) -> MinimizedEvidencePackage:
    """Build a strictly minimized context package for verification dispatch.

    Never includes secrets, full repositories, or prior conversation transcripts.
    """
    fingerprint = str(finding.get("fingerprint") or finding.get("finding_id") or "unknown")
    title = str(finding.get("title") or "Untitled finding")
    category = str(finding.get("category") or "GENERAL")
    severity = str(finding.get("severity") or "HIGH")
    file_path = str(finding.get("file_path") or "") or None
    line_start = finding.get("line_start")
    line_end = finding.get("line_end")
    symbol = str(finding.get("symbol") or "") or None

    excerpt = str(finding.get("evidence") or "")
    if len(excerpt.encode("utf-8")) > max_bytes:
        # Truncate by encoded bytes, not characters (multi-byte text could otherwise exceed max_bytes).
        excerpt = (
            excerpt.encode("utf-8")[: max_bytes // 2].decode("utf-8", "ignore")
            + "\n... [TRUNCATED FOR CONTEXT MINIMIZATION] ..."
        )

    repro = str(finding.get("reproduction_steps") or finding.get("impact") or "None documented")
    expected = str(finding.get("expected_behavior") or "System adheres to security invariants")
    actual = str(finding.get("actual_behavior") or finding.get("impact") or "Vulnerability present")
    reasoning = str(
        finding.get("technical_rationale")
        or finding.get("recommendation")
        or finding.get("impact")
        or ""
    )

    raw_payload = f"{fingerprint}:{file_path}:{line_start}:{line_end}:{excerpt}:{reasoning}"
    content_hash = hashlib.sha256(raw_payload.encode("utf-8")).hexdigest()
    raw_size = len(raw_payload.encode("utf-8"))

    return MinimizedEvidencePackage(
        finding_fingerprint=fingerprint,
        title=title,
        category=category,
        severity=severity,
        file_path=file_path,
        line_range=(line_start, line_end),
        symbol=symbol,
        source_excerpt=excerpt,
        reproduction_steps=repro,
        expected_behavior=expected,
        actual_behavior=actual,
        primary_reasoning=reasoning,
        evidence_gate_outcome=evidence_gate_status,
        raw_size_bytes=raw_size,
        content_hash=content_hash,
    )
