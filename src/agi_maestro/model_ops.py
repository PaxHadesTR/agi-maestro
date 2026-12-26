"""The spending model operations as one document each, shared by the terminal and the GUI (ADR 0019 §2).

``agimaestro models sync|measure|probe|research|evidence|propose`` run these functions in the foreground, and the
GUI's ``models.*`` families run the same functions as an Engine job (``engine.model_task``), so the two surfaces
cannot spend different quota or record different rows. Each function returns the document the command prints and
raises what the command raises; the printing and the exit codes stay in ``cli.py``.

The *plans* below (``sync_plan``, ``measure_plan``, ``probe_plan``, ``research_plan``, ``evidence_plan``) are what a
preview reads: they select the models and count the calls without dispatching anything, so a confirmation lists
exactly what the job will spend — the models, the calls each one makes and the quota pool each one draws from. A plan
never starts a CLI: the catalogue listing is named, not run, and the quota is the last reading the program recorded
(``model_quota.latest_reading``) rather than a fresh ``agy -p /usage``.
"""

from __future__ import annotations

import argparse
from pathlib import Path
from typing import Any, Callable, Mapping, Sequence

# The operations one `model_task` job can run, and the ones whose terminal command takes the measurement lock
# (`cli._run_models_command`'s `spends` test): `models measure`, `models evidence` (collect) and `models sync` with
# `--probe`, `--measure` or `--evidence`. `models probe` and `models research` spend quota too, but the terminal runs
# them without the lock, so the job does as well.
OPERATIONS: tuple[str, ...] = ("sync", "measure", "probe", "research", "evidence", "propose", "review")
LOCKED_OPERATIONS: frozenset[str] = frozenset({"measure", "evidence"})

# The defaults of the commands' own options (`agimaestro models ... --help`), so a GUI payload that names none spends
# what the terminal command spends. `cli.build_parser` reads them from here, so the two cannot drift apart.
SYNC_TIMEOUT_SECONDS = 90
SYNC_PROBE_MAX = 4
SYNC_MEASURE_MAX = 6
MEASURE_MAX_MODELS = 3
MEASURE_REPS = 1
PROBE_MAX = 4
PROBE_TIMEOUT_SECONDS = 300
RESEARCH_TIMEOUT_SECONDS = 600
EVIDENCE_TIMEOUT_SECONDS = 900
SETUP_ESTIMATED_TOKENS = 5000

Progress = Callable[[str], None] | None


# --- the commands' own work ------------------------------------------------------------------------------------------

def sync_document(
    db_path: Path,
    *,
    probe: bool = False,
    measure: bool = False,
    evidence: bool = False,
    research_new: bool = False,
    propose: bool = False,
    review: str | None = None,
    probe_max: int = SYNC_PROBE_MAX,
    measure_max: int = SYNC_MEASURE_MAX,
    timeout: int = SYNC_TIMEOUT_SECONDS,
    backends: Sequence[str] | None = None,
    progress: Progress = None,
) -> dict[str, Any]:
    """The work of ``models sync`` with the flags given: the CLI's own function, without its printing.

    ``cli._models_sync`` stays the one implementation (the terminal's tests patch its internals), so this builds the
    namespace the command builds and calls it with the caller's database. With ``propose`` the shared path recomputes
    the eligibility table from the snapshot's own facts after the probes and gate runs and before the proposal
    (``discovery.refresh_eligibility``), so every surface that syncs — the command, ``models setup``, the
    ``model_measure`` and ``model_sync`` jobs and the GUI's operations — proposes from what the run measured.

    ``backends`` is the ``--backend`` filter the terminal takes (``models setup --backend vibe``): the run then
    probes, gates and estimates only those backends and leaves the others' quota alone. A name that is not a known
    backend is refused here, before anything is spent.
    """
    from agi_maestro import cli
    from agi_maestro.model_registry import normalize_backends

    args = argparse.Namespace(
        models_command="sync",
        probe=bool(probe),
        measure=bool(measure),
        evidence=bool(evidence),
        research_new=bool(research_new),
        propose=bool(propose),
        review=review,
        probe_max=int(probe_max),
        measure_max=int(measure_max),
        timeout=int(timeout),
        backends=list(normalize_backends(backends) or ()) or None,
    )
    return cli._models_sync(args, db_path=Path(db_path), progress=progress)


def measure_document(
    db_path: Path,
    *,
    models: Sequence[str] | None = None,
    max_models: int = MEASURE_MAX_MODELS,
    reps: int = MEASURE_REPS,
    progress: Progress = None,
) -> dict[str, Any]:
    """``models measure``: the two-call gate for the models named, else the measurement plan's models.

    A named run answers the plan's own ``measured`` and ``deferred`` blocks beside its ``runs`` and ``summary``, so
    ``model_task`` and the GUI record what the run measured and what the quota reserve postponed.
    """
    from agi_maestro.model_benchmarks import (
        GATE_SUITES,
        measure_model,
        measurement_key,
        measurements,
        run_measurements,
    )
    from agi_maestro.model_quota import read_quota

    db = Path(db_path)
    named = [str(model) for model in (models or []) if str(model).strip()]
    if named:
        runs = {
            model: measure_model(db, model, reps=int(reps), suites=set(GATE_SUITES), progress=progress)
            for model in named
        }
        summary = measurements(db)
        # The terminal prints ``runs``; the job and the GUI read ``measured`` and ``deferred`` exactly as the plan's
        # document answers them, so a named run states what it really did: a model the quota reserve postponed is
        # deferred, never measured (ADR 0016 §2).
        measured: dict[str, int] = {}
        deferred: list[dict[str, str]] = []
        for model, found in runs.items():
            if any(str(run.get("status") or "") != "POSTPONED" for run in found):
                measured[model] = len(found)
            elif found:
                deferred.append({"model": model, "reason": "QUOTA_RESERVED"})
        return {
            "runs": runs,
            "summary": {model: summary.get(measurement_key(model)) for model in named},
            "measured": measured,
            "deferred": deferred,
        }
    return run_measurements(
        db, quota=read_quota(db_path=db), max_models=int(max_models), reps=int(reps), progress=progress
    )


def probe_document(
    db_path: Path,
    *,
    models: Sequence[str] | None = None,
    reprobe: bool = False,
    max_probes: int = PROBE_MAX,
    timeout: int = PROBE_TIMEOUT_SECONDS,
    progress: Progress = None,
) -> dict[str, Any]:
    """``models probe``: the deterministic fixture suite for the selected models."""
    from agi_maestro.model_probes import probe_models

    return probe_models(
        Path(db_path),
        models=[str(model) for model in models] if models else None,
        only_unprobed=not bool(reprobe),
        max_probes=int(max_probes),
        timeout_seconds=int(timeout),
        progress=progress,
    )


def research_document(
    db_path: Path, *, timeout: int = RESEARCH_TIMEOUT_SECONDS, lines: Sequence[str] | None = None
) -> dict[str, Any]:
    """``models research``: one web research session about the catalogue's model lines.

    ``lines`` narrows the session to the lines named, as the GUI's confirmation does; the terminal command names
    none, so it researches every policy-allowed line.
    """
    from agi_maestro.model_research import run_research

    return run_research(
        Path(db_path),
        timeout_seconds=int(timeout),
        lines=[str(line) for line in lines] if lines is not None else None,
    )


def evidence_document(db_path: Path, *, timeout: int = EVIDENCE_TIMEOUT_SECONDS) -> dict[str, Any]:
    """``models evidence``: one evidence session, and the verified numbers now in use."""
    from agi_maestro.model_evidence import current_evidence, run_evidence

    db = Path(db_path)
    result = run_evidence(db, timeout_seconds=int(timeout))
    result["current"] = current_evidence(db)
    return result


def propose_document(db_path: Path) -> dict[str, Any]:
    """``models propose``: store a routing-table proposal from the measurements, and its notices.

    The proposal reads the eligibility table of the latest discovery snapshot, and that table was computed with the
    policy and the measured pool capacities of the moment the snapshot was taken. The proposal therefore recomputes
    it from the snapshot's own facts first — ``discovery.refresh_eligibility`` runs no agent CLI and spends no
    quota, exactly as the sync does before its own proposal — and the document reports it under ``eligibility``. No
    measurement is needed for a model to be ACTIVE (ADR 0024 §4).
    """
    from agi_maestro import discovery
    from agi_maestro.backends.base import Eligibility
    from agi_maestro.model_notices import notices_from_sync
    from agi_maestro.model_routing_proposals import create_proposal, maybe_auto_approve

    db = Path(db_path)
    refreshed = discovery.refresh_eligibility(db)
    proposal = create_proposal(db)
    if refreshed is not None:
        proposal["eligibility"] = {
            "snapshot_taken_at": refreshed.taken_at,
            "active": sum(1 for row in refreshed.eligibility if row.state is Eligibility.ACTIVE),
        }
    auto = maybe_auto_approve(db, proposal)
    if auto is not None:
        proposal["auto_approval"] = auto
    # The chat hears about a table change or a waiting proposal however the proposal was made.
    proposal["notices"] = notices_from_sync(db, {"proposal": proposal, "auto_approval": auto})
    return proposal


def run_review(db_path: Path, *, reasons: Sequence[str]) -> dict[str, Any]:
    """One advisor review over today's eligibility (ADR 0024 §2).

    The stored eligibility rows may come from an older policy, quota reading or program version. The advisor would
    then spend places on models the proposal drops right after, so the table is recomputed from the latest snapshot's
    own facts first, exactly as the proposal does: no CLI runs. A refresh that fails leaves the stored rows.
    """
    from agi_maestro import discovery, model_review

    try:
        discovery.refresh_eligibility(Path(db_path))
    except Exception:  # noqa: BLE001 - the review still has the stored rows, and the proposal reports the problem
        pass
    return model_review.run(Path(db_path), reasons=reasons)


def review_document(db_path: Path) -> dict[str, Any]:
    """``models review``: run one advisor review now, then propose the routing table."""
    from agi_maestro import model_review

    db = Path(db_path)
    run_review(db, reasons=["requested"])
    proposal = propose_document(db)
    latest = model_review.latest(db)
    document = dict(latest) if latest is not None else {"status": "FAILED", "review_id": None}
    document["proposal"] = proposal
    return document


def takes_measurement_lock(operation: str, params: Mapping[str, Any] | None = None) -> bool:
    """Whether one operation's terminal command takes the measurement lock, which is the test the job makes too.

    ``cli._run_models_command`` takes ``locks/models-measure.lock`` for ``models measure``, for ``models evidence``
    (collect, not ``--show``) and for ``models sync`` with ``--probe``, ``--measure`` or ``--evidence``. ``models
    probe`` and ``models research`` spend model quota but the terminal runs them without the lock, so a GUI job of
    either never parks a foreground measurement as BUSY.
    """
    values = dict(params or {})
    if str(operation) == "sync":
        return bool(values.get("probe") or values.get("measure") or values.get("evidence"))
    return str(operation) in LOCKED_OPERATIONS


def run_operation(
    db_path: Path, operation: str, params: Mapping[str, Any] | None = None, *, progress: Progress = None
) -> dict[str, Any]:
    """Run one operation by name, as the ``model_task`` job of the GUI's family does.

    Every parameter is read explicitly, so a payload that carries a key the operation does not take changes nothing
    instead of raising a ``TypeError`` inside a job.
    """
    name = str(operation or "").strip()
    if name not in OPERATIONS:
        raise ValueError(f"Unknown model operation '{operation}': use one of {', '.join(OPERATIONS)}.")
    values = dict(params or {})
    if name == "sync":
        return sync_document(
            db_path,
            probe=bool(values.get("probe")),
            measure=bool(values.get("measure")),
            evidence=bool(values.get("evidence")),
            research_new=bool(values.get("research_new")),
            propose=bool(values.get("propose")),
            probe_max=int(values.get("probe_max") or SYNC_PROBE_MAX),
            measure_max=int(values.get("measure_max") or SYNC_MEASURE_MAX),
            timeout=int(values.get("timeout") or SYNC_TIMEOUT_SECONDS),
            # The `--backend` filter of a sync job: no filter named is every backend, exactly as the command's option.
            backends=[str(backend) for backend in (values.get("backends") or [])] or None,
            progress=progress,
        )
    if name == "measure":
        return measure_document(
            db_path,
            # No model named is the command's own plan, exactly as `--model` absent is: `None`, not an empty list.
            models=[str(model) for model in (values.get("models") or [])] or None,
            max_models=int(values.get("max_models") or MEASURE_MAX_MODELS),
            reps=int(values.get("reps") or MEASURE_REPS),
            progress=progress,
        )
    if name == "probe":
        return probe_document(
            db_path,
            models=[str(model) for model in (values.get("models") or [])] or None,
            reprobe=bool(values.get("reprobe")),
            max_probes=int(values.get("max_probes") or PROBE_MAX),
            timeout=int(values.get("timeout") or PROBE_TIMEOUT_SECONDS),
            progress=progress,
        )
    if name == "research":
        return research_document(
            db_path,
            timeout=int(values.get("timeout") or RESEARCH_TIMEOUT_SECONDS),
            # No line named is the command's own session, exactly as the terminal runs it: `None`, not an empty list.
            lines=[str(line) for line in (values.get("lines") or [])] or None,
        )
    if name == "evidence":
        return evidence_document(db_path, timeout=int(values.get("timeout") or EVIDENCE_TIMEOUT_SECONDS))
    if name == "review":
        return review_document(db_path)
    return propose_document(db_path)


# --- the plans a preview reads ---------------------------------------------------------------------------------------

def catalogue_call() -> dict[str, Any]:
    """The one process ``models sync`` starts: ``agy models``, and the executable it runs.

    A CLI that is not installed no longer refuses the whole sync: ``agy models`` is agy's own catalogue, and the
    other backends' models, the published index, the advisor's review and the table are read without it (ADR 0024
    §1). The answer then names the skip — ``status: SKIPPED``, ``reason: NOT_INSTALLED`` and ``executable: None`` —
    so a preview can say the step does not run instead of refusing the operation for a catalogue nobody asked
    about. Nothing is run: the lookup is a filesystem check.
    """
    from agi_maestro.model_catalog import CATALOG_NOT_INSTALLED, CATALOG_NOT_INSTALLED_DETAIL
    from agi_maestro.model_registry import agy_executable

    executable = agy_executable()
    if executable is None:
        return {"command": "agy models", "executable": None, "status": "SKIPPED",
                "reason": CATALOG_NOT_INSTALLED, "detail": CATALOG_NOT_INSTALLED_DETAIL}
    return {"command": "agy models", "executable": str(executable), "status": "RUNS", "reason": None}


def probe_plan(
    db_path: Path,
    *,
    models: Sequence[str] | None = None,
    reprobe: bool = False,
    max_probes: int = PROBE_MAX,
) -> dict[str, Any]:
    """The models ``models probe`` will probe, the fixtures each one reads, and what it skips.

    ``probe_candidates`` is the command's own selection, so the plan names the same models in the same order; the
    fixture count is the suite's own file count, which is what one probe call sends.
    """
    from agi_maestro.model_probes import SUITE_VERSION, load_suite, probe_candidates

    db = Path(db_path)
    selection = probe_candidates(
        db,
        models=[str(model) for model in models] if models else None,
        only_unprobed=not bool(reprobe),
    )
    ordered = list(selection["candidates"])
    todo = ordered[: max(0, int(max_probes))]
    deferred = [{"model": model, "reason": "MAX_PROBES_REACHED"} for model in ordered[len(todo):]]
    try:
        files, _truth = load_suite()
        fixtures = len(files)
    except (OSError, ValueError):  # a broken install is the probe's own failure, never a preview's
        fixtures = 0
    return {
        "suite_version": SUITE_VERSION,
        "fixtures": fixtures,
        "models": todo,
        "skipped": list(selection["skipped"]) + deferred,
        "detail": selection.get("detail"),
    }


def measure_plan(
    db_path: Path, *, models: Sequence[str] | None = None, max_models: int = MEASURE_MAX_MODELS
) -> dict[str, Any]:
    """The models ``models measure`` will gate, the calls each one makes and the pool each one spends.

    A named model is gated with the whole gate suite (``GATE_SUITES``: one FIND and one VERIFY call); without names
    the plan is ``measurement_plan``'s, which is the command's own selection, and a model whose gate is complete but
    whose category suites are missing gets exactly those. The quota is the last reading the program recorded, so a
    pool that moved since then is noticed when the job reads the live one.
    """
    from agi_maestro.model_benchmarks import GATE_SUITES, BenchmarkError, measurement_plan, quota_pool_of
    from agi_maestro.model_probes import policy_family
    from agi_maestro.model_quota import latest_reading
    from agi_maestro.model_registry import hard_policy_violation

    db = Path(db_path)
    quota = latest_reading(db)
    named = [str(model) for model in (models or []) if str(model).strip()]
    if named:
        entries = []
        for model in named:
            # The check `run_suite` makes before its first call, so a model the policy denies is refused here.
            violation = hard_policy_violation(model, family=policy_family(db, model, None))
            if violation:
                raise BenchmarkError(f"Model '{model}' may not be measured: {violation}")
            entries.append(
                {
                    "model": model,
                    "calls": len(GATE_SUITES),
                    "suites": list(GATE_SUITES),
                    "pool": quota_pool_of(db, model),
                    "reason": "NAMED",
                }
            )
        return {"models": entries, "deferred": [], "quota": quota, "named": True}
    plan = measurement_plan(db, quota=quota, max_models=int(max_models))
    entries = []
    for item in plan["todo"]:
        suites = list(item.get("suites") or GATE_SUITES)
        entries.append(
            {
                "model": item["model"],
                "calls": len(suites),
                "suites": suites,
                "pool": quota_pool_of(db, item["model"]),
                "reason": item.get("reason"),
            }
        )
    return {"models": entries, "deferred": list(plan["deferred"]), "quota": quota, "named": False}


def research_plan(db_path: Path, *, lines: Sequence[str] | None = None) -> dict[str, Any]:
    """The model lines ``models research`` researches and the model that does the research.

    The command researches every policy-allowed line of the catalogue (``research_targets``); ``lines`` narrows the
    session to the lines named — the same narrowing ``run_research`` applies — and a line the catalogue does not
    offer is refused with the command's own message.
    """
    from agi_maestro.model_research import narrow_targets, research_targets, resolve_research_backend

    db = Path(db_path)
    targets = research_targets(db)
    if not targets:
        raise ValueError("No policy-allowed models in the catalogue; run `agimaestro models sync` first.")
    narrowed = narrow_targets(targets, lines)
    picked = resolve_research_backend(db)
    return {
        "lines": list(narrowed),
        "targets": targets,
        "model": picked[1] if picked is not None else None,
        "backend": picked[0].name if picked is not None else None,
    }


def evidence_plan(db_path: Path) -> dict[str, Any]:
    """What ``models evidence`` reads: the published benchmark sources, and the model that reads them.

    The sources are the benchmarks the engine understands (``model_evidence.BENCHMARKS``) and the vendor hosts it
    accepts for the families the catalogue offers; the pages themselves are read by the program's own fetcher
    (``model_evidence.FETCH``) when the session runs, never by a preview.
    """
    from agi_maestro.model_evidence import BENCHMARKS, VENDOR_HOSTS_BY_FAMILY
    from agi_maestro.model_research import research_targets, resolve_research_backend, target_families

    db = Path(db_path)
    targets = research_targets(db)
    if not targets:
        raise ValueError("No policy-allowed models in the catalogue; run `agimaestro models sync` first.")
    picked = resolve_research_backend(db)
    families = target_families(db)
    hosts = sorted({host for family in families.values() for host in VENDOR_HOSTS_BY_FAMILY.get(family, ())})
    return {
        "lines": sorted(targets),
        "benchmarks": [str(spec["name"]) for _key, spec in sorted(BENCHMARKS.items())],
        "hosts": hosts,
        "model": picked[1] if picked is not None else None,
        "backend": picked[0].name if picked is not None else None,
    }


def sync_plan(
    db_path: Path,
    *,
    probe: bool = False,
    measure: bool = False,
    evidence: bool = False,
    research_new: bool = False,
    propose: bool = False,
    probe_max: int = SYNC_PROBE_MAX,
    measure_max: int = SYNC_MEASURE_MAX,
) -> dict[str, Any]:
    """What ``models sync`` with these flags will call, without calling anything.

    The catalogue listing is one ``agy models`` process; ``probe`` adds the probe candidates, ``measure`` the
    measurement plan's models, ``research_new`` the lines the latest research does not cover, ``evidence`` one
    evidence session, and ``propose`` one proposal. A step the flags do not ask for is ``None``.
    """
    from agi_maestro.model_research import unresearched_lines

    db = Path(db_path)
    plan: dict[str, Any] = {
        "catalog": catalogue_call(),
        "probes": probe_plan(db, max_probes=probe_max) if probe else None,
        "measure": measure_plan(db, max_models=measure_max) if measure else None,
        "research": None,
        "evidence": evidence_plan(db) if evidence else None,
        "propose": bool(propose),
    }
    if research_new:
        lines = unresearched_lines(db)
        if lines:
            plan["research"] = research_plan(db, lines=lines)
    return plan


def setup_steps() -> tuple[str, ...]:
    """The steps ``models setup`` runs, in the order the plan runs them (``cli.run_models_setup``)."""
    return ("index", "review", "propose")


def estimate(
    db_path: Path, *, probe_max: int = SYNC_PROBE_MAX, measure_max: int = SYNC_MEASURE_MAX
) -> dict[str, Any]:
    """The command's own pre-spend estimate, or the empty one when there is nothing to estimate."""
    from agi_maestro import model_lanes

    try:
        return model_lanes.estimate_for_run(Path(db_path), probe_max=probe_max, measure_max=measure_max)
    except Exception:  # noqa: BLE001 - a missing catalogue or snapshot is "nothing to estimate", not a failure
        return {"lanes": 1, "spends_quota": True, "backends": {}, "expected_seconds": 0.0, "expected_minutes": 0.0}
