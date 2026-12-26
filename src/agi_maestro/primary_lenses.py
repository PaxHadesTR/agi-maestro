"""Multi-pass primary audit: several independent read-only passes, each with its own checks.

One conversation that had to cover every audit area in a few minutes was the main limit on audit depth: the model
spreads its attention over security, runtime behaviour and correctness at once and stops early. Audits run about
once a week, so the primary audit now runs one pass per pass of the resolved profile in parallel (15 minutes each),
each with the checks of that pass, and merges their candidates before the usual second-pass verification.
``AGI_MAESTRO_PRIMARY_PASSES=1`` restores the single pass.

The passes and their checks are package data (``audit_catalog``, ADR 0014 §2 and §5), not code: today's three lenses
are the three passes of ``standard``. Every function here takes the profile a run resolved; without one it resolves
``standard``, so a caller that predates profiles keeps today's behaviour.
"""

from __future__ import annotations

import os
from collections import Counter
from typing import Any

from agi_maestro.audit_catalog import agent_checks, is_enrichment, resolve_profile

PRIMARY_LENS_TIMEOUT_SECONDS = 900


def dominant_category(checks: list[dict[str, Any]]) -> str | None:
    """The category most of a pass's checks share; ties take the first check's category (ADR 0014 step 9).

    A primary pass prefers the models measured on the category it is mostly about, so each pass names one. A pass
    without a categorised check has none, and its candidates keep the routing table's order.
    """
    categories = [str(check.get("category") or "").strip() for check in checks]
    categories = [category for category in categories if category]
    if not categories:
        return None
    counts = Counter(categories)
    best = max(counts.values())
    return next(category for category in categories if counts[category] == best)


def _check_line(check: dict[str, Any]) -> str:
    """``- <ID> (<category>): <title>: <focus>``, the one line an auditor model gets per check.

    Only catalog fields are rendered here; project rules live in the prompt's fenced ``PROJECT RULES`` section
    before the output contract (ADR 0014 §6).
    """
    return f"- {check['id']} ({check['category']}): {check['title']}: {check['focus']}"


def _pass_focus(one_pass: dict[str, Any]) -> str:
    """The pass's focus, built from the focus texts of its checks."""
    return " ".join(str(check["focus"]) for check in one_pass["checks"])


def _resolved(resolved: dict[str, Any] | None) -> dict[str, Any]:
    """The profile a run resolved, or ``standard`` when the caller has none (the default stays ``standard``)."""
    return resolve_profile() if resolved is None else resolved


def _passes(resolved: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """The passes of the resolved profile, each with its checks and its focus."""
    out: list[dict[str, Any]] = []
    for one_pass in _resolved(resolved)["passes"]:
        checks = [c for c in one_pass["checks"] if not is_enrichment(c)]
        if not checks:
            continue
        out.append({
            "key": str(one_pass["key"]),
            "title": str(one_pass["title"]),
            "checks": checks,
            "focus": _pass_focus({"checks": checks}),
        })
    return out


def coverage_checklist(resolved: dict[str, Any] | None = None) -> str:
    """One line per agent check of the profile, for the prompt of a single-pass audit."""
    checks = agent_checks(_resolved(resolved))
    lines = [_check_line(check) for check in checks]
    if any(check.get("rubric_texts") for check in checks):
        lines.append("Project rules for these checks are in the PROJECT RULES section above.")
    return "\n".join(lines)


def active_lenses(resolved: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """The passes to run; a single pass (no lens) when AGI_MAESTRO_PRIMARY_PASSES=1."""
    passes = _passes(resolved)
    try:
        n = int(os.environ.get("AGI_MAESTRO_PRIMARY_PASSES", str(len(passes))))
    except ValueError:
        n = len(passes)
    if n <= 1:
        return []
    return passes[:n]


def lens_prompt(prompt: str, lens: dict[str, Any], index: int, total: int) -> str:
    checks = "\n".join(_check_line(check) for check in lens["checks"])
    rules_note = (
        "Project rules for these checks are in the PROJECT RULES section above.\n"
        if any(check.get("rubric_texts") for check in lens["checks"])
        else ""
    )
    return (
        f"{prompt}\n\nMULTI-PASS AUDIT - PASS {index}/{total}: {lens['title'].upper()}\n"
        f"This is one of {total} independent passes over the same repository and snapshot. Focus this pass on: "
        f"{lens['focus']}\n"
        f"The checks of this pass:\n{checks}\n"
        f"{rules_note}"
        "Every finding must carry `check_id`, one of the ids above.\n"
        "Read every manifest file that is relevant to this focus completely (not only the first lines). Report only "
        "findings within this focus; the other passes cover the rest. Be thorough rather than fast: do not stop "
        "early, but prefer well-evidenced findings over speculation.\n"
    )


_SEVERITY_RANK = {"CRITICAL": 5, "HIGH": 4, "MEDIUM": 3, "LOW": 2, "INFO": 1}


def _overlaps(a: dict[str, Any], b: dict[str, Any]) -> bool:
    if str(a.get("file_path") or "").replace("\\", "/") != str(b.get("file_path") or "").replace("\\", "/"):
        return False
    if (a.get("symbol") or None) != (b.get("symbol") or None):
        return False
    try:
        return int(a["line_start"]) <= int(b["line_end"]) and int(b["line_start"]) <= int(a["line_end"])
    except (KeyError, TypeError, ValueError):
        return False


def _same_defect_class(a: dict[str, Any], b: dict[str, Any]) -> bool:
    """The same check, or the same normalized subcategory: the category is the check's and no longer tells them apart."""
    check_a = str(a.get("check_id") or "").strip()
    check_b = str(b.get("check_id") or "").strip()
    sub_a = " ".join(str(a.get("subcategory") or "").strip().upper().split())
    sub_b = " ".join(str(b.get("subcategory") or "").strip().upper().split())
    if sub_a and sub_b:
        # Both passes named the defect: different names are different defects, even under one broad check.
        return sub_a == sub_b
    return bool(check_a) and check_a == check_b


def merge_lens_findings(per_lens: list[tuple[str, list[dict[str, Any]]]]) -> list[dict[str, Any]]:
    """Merge the passes' candidates: the same (normalized) fingerprint, or the same file + symbol with overlapping
    lines and the same check or subcategory, is one finding (the higher severity wins; every fingerprint seen for it
    keeps matching later passes). Colliding finding_ids get the lens as a prefix, within the 128-character limit."""
    from agi_maestro.db import compute_finding_fingerprint

    merged: list[dict[str, Any]] = []
    seen_fps: list[set[str]] = []
    for lens_key, findings in per_lens:
        for f in findings:
            item = dict(f)
            fp = compute_finding_fingerprint("", item)
            idx = next((i for i, m in enumerate(merged) if fp in seen_fps[i]
                        or (_overlaps(m, item) and _same_defect_class(m, item))), None)
            if idx is not None:
                dup = merged[idx]
                seen_fps[idx].add(fp)
                if _SEVERITY_RANK.get(str(item.get("severity")), 0) > _SEVERITY_RANK.get(str(dup.get("severity")), 0):
                    keep_id = dup["finding_id"]
                    dup.clear()
                    dup.update(item, finding_id=keep_id)
                continue
            ids = {str(m.get("finding_id")) for m in merged}
            fid = str(item.get("finding_id"))
            n = 1
            while fid in ids:
                prefix = f"{lens_key}-" if n == 1 else f"{lens_key}{n}-"
                fid = (prefix + str(item.get("finding_id")))[:128]
                n += 1
            item["finding_id"] = fid
            merged.append(item)
            seen_fps.append({fp})
    return merged
