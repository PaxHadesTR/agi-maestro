"""Which discovered models may be routed to, and why not (ADR 0011 §4, §5; ADR 0024 §4).

A pure function over facts: discovery, the model list and the user policy. It never runs a CLI and never reads the
database; the discovery module gathers the facts and stores the rows.

No measurement is a rule here (ADR 0024 §4): a model that passes every other rule is ``ACTIVE``, measured or not —
its first real work is its trial. The ``UNMEASURED`` reason survives only for a backend that lists no models at all,
and as a value stored snapshots and older tables still carry.

Rules, first match wins, so every row has exactly one reason:

1. the backend is not installed: ``NOT_INSTALLED`` (one row ``<backend>:*``). An installed backend that lists no
   models also gets one ``<backend>:*`` row, by rules 2, 3, 4 and else ``UNMEASURED`` ("lists no models"); such a row is
   terminal until the backend lists models (rule 5 has nothing to reserve);
2. the hard policy of the backend does not allow the model's family (unknown included): ``HARD_POLICY``;
3. user policy: a never-worker backend (``ADVISOR_ONLY``), a denied family or model (``USER_POLICY``). A model of
   the configured advisor's backend (``[advisor] backend``) is ``ESCALATION`` with ``ADVISOR_ESCALATION`` instead of
   ``ADVISOR_ONLY`` when the user policy keeps that backend out of regular work and the backend reports
   ``write_mode = FILE_TOOLS`` (ADR 0012 §7): it is never a regular candidate, only an escalation. A denied family or
   model, and a CLI that reports no login, win over the escalation: a model the user excluded, or one whose backend
   is logged out, is never ``ESCALATION``. A backend the policy names in ``[policy] spillover_backends`` (``claude``
   by default) is the exception (ADR 0023 §1-§2): its models are evaluated by the rules below like any other model,
   so they become ``ACTIVE`` like any other model, and the router ranks them in the top tiers and as the ENTRY and
   STANDARD tiers' quota spillover. The escalation dispatch keeps reading them as escalation candidates
   (``dispatch_bridge.escalation_candidates``), so a fix that escalates still finds the advisor's backend;
4. the CLI says it is logged out: ``NOT_LOGGED_IN``;
5. a subscription on a free plan, while the user's policy keeps those as reserves: ``RESERVE`` / ``QUOTA_TOO_SMALL``;
6. one of the model's quota pools holds too few calls per window (``quota_capacity``, ADR 0023 §3):
   ``QUOTA_TOO_SMALL``, when it is measured below ``[policy] min_relative_capacity`` of the largest pool of the same
   backend (0.5 by default), or below ``[policy] min_calls_per_window`` when that absolute floor is set (0, off, by
   default). An unknown capacity excludes nothing, and so does a backend with one pool;
7. otherwise ``ACTIVE``, whether a measurement exists or not (ADR 0024 §4).

A model the previous snapshot listed for an installed, logged-in backend but the current listing does not keeps its
row as ``EXCLUDED`` with reason ``NOT_OFFERED``: the backend no longer offers it, so it does not silently disappear.
The row survives 30 days after the model was last seen, then disappears; a model that returns is evaluated normally
again. A ref that was only one spelling of a model still offered under another ref (vibe's built-in alias and the
owner's own alias name the same provider model at the same effort) is not withdrawn at all: the model never left.

``BELOW_QUALITY_FLOOR`` and ``NOT_EFFICIENT`` are the router's verdicts on measured models (step 5), not this module's.
``ESCALATION`` rows never enter a routing table either: the router ranks ``ACTIVE`` models only (ADR 0011 §6).
"""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from datetime import date, datetime, timezone
from types import MappingProxyType
from typing import Any, Iterable, Mapping

from agi_maestro.backends.base import (
    UNKNOWN_FAMILY,
    Discovery,
    Eligibility,
    EligibilityReason,
    EligibilityRow,
    ModelInfo,
    WriteMode,
)

ANY_KNOWN_FAMILY = "*"
NOT_OFFERED_DAYS = 30
_LAST_SEEN_RE = re.compile(r"last seen (\d{4}-\d{2}-\d{2})")

# Hard policy (ADR 0011 §4): the model families each backend may run. A backend missing here runs nothing.
HARD_POLICY: Mapping[str, frozenset[str]] = MappingProxyType({
    "agy": frozenset({"gemini", "claude", "gpt"}),
    "vibe": frozenset({"deepseek", "glm", "mistral"}),
    "codex": frozenset({"gpt"}),
    "claude": frozenset({"claude"}),
    "ollama": frozenset({ANY_KNOWN_FAMILY}),
})

FREE_PLANS = frozenset({"free"})
FREE_PLAN_MODES = ("reserve", "exclude", "allow")
# The backends that are top-tier workers and quota spillovers when the policy names them (ADR 0023 §1): a setting,
# never a name check in the code. ``claude`` is the owner's decision of 2026-12-21.
DEFAULT_SPILLOVER_BACKENDS = ("claude",)
# The defaults of the small-pool rule (ADR 0023 §3). The absolute floor is off: on the owner's data no pool reaches a
# hundred heavy calls in a week, so it excluded every pool of the backend it was meant to judge. The relative one —
# far below the largest pool of the same backend — is on, and ``0`` turns either rule off.
DEFAULT_MIN_CALLS_PER_WINDOW = 0
DEFAULT_MIN_RELATIVE_CAPACITY = 0.5


class PolicyError(ValueError):
    """The [policy] table of config.toml is malformed."""


@dataclass(frozen=True)
class UserPolicy:
    """The [policy] table of config.toml. It can only narrow the hard policy (ADR 0004)."""

    never_worker: frozenset[str] = frozenset()                 # backends never used as workers (advisor at most)
    deny_families: Mapping[str, frozenset[str]] = field(default_factory=dict)  # backend -> families
    deny_models: frozenset[str] = frozenset()                  # refs ("vibe:glm-5-3")
    free_plan: str = "reserve"                                 # reserve | exclude | allow
    # The never-worker backends that do work as regular candidates anyway (ADR 0023 §1): top tiers and quota
    # spillover. A backend that is not in ``never_worker`` is a regular candidate whatever this says.
    spillover_backends: frozenset[str] = frozenset(DEFAULT_SPILLOVER_BACKENDS)
    # A pool far below the largest pool of its backend is excluded (ADR 0023 §3): the fraction of that pool's calls
    # per window the pool must reach. 0 turns the rule off.
    min_relative_capacity: float = DEFAULT_MIN_RELATIVE_CAPACITY
    # The absolute floor of the same rule: a pool measured at fewer calls per window than this is excluded. 0 turns it
    # off, and it is the default.
    min_calls_per_window: int = DEFAULT_MIN_CALLS_PER_WINDOW

    @classmethod
    def from_config(cls, config: Mapping[str, Any] | None) -> "UserPolicy":
        """Read ``[policy]``. Unknown keys are an error, so a typo cannot silently widen anything."""
        table = (config or {}).get("policy", {})
        if not isinstance(table, Mapping):
            raise PolicyError("[policy] must be a table.")
        unknown = set(table) - {
            "never_worker", "deny_families", "deny_models", "free_plan", "spillover_backends",
            "min_calls_per_window", "min_relative_capacity",
        }
        if unknown:
            raise PolicyError(f"Unknown [policy] keys: {sorted(unknown)}.")
        free_plan = str(table.get("free_plan", "reserve")).strip().lower()
        if free_plan not in FREE_PLAN_MODES:
            raise PolicyError(f"policy.free_plan must be one of {list(FREE_PLAN_MODES)}, not {free_plan!r}.")
        deny_families = _deny_families(table.get("deny_families", {}))
        return cls(
            never_worker=_names(table.get("never_worker", ()), "policy.never_worker"),
            deny_families=deny_families,
            deny_models=_names(table.get("deny_models", ()), "policy.deny_models"),
            free_plan=free_plan,
            spillover_backends=_names(
                table.get("spillover_backends", DEFAULT_SPILLOVER_BACKENDS), "policy.spillover_backends"
            ),
            min_relative_capacity=_fraction(
                table.get("min_relative_capacity", DEFAULT_MIN_RELATIVE_CAPACITY)
            ),
            min_calls_per_window=_count(table.get("min_calls_per_window", DEFAULT_MIN_CALLS_PER_WINDOW)),
        )


def _deny_families(raw: Any) -> dict[str, frozenset[str]]:
    """``policy.deny_families`` as ``{backend: families}``: a table of ``backend = [families]``, the only shape.

    The GUI's Settings screen edits it as ``backend:family`` refs and writes the table (``gui_settings``), so the file
    keeps one shape and the terminal's rule is unchanged.
    """
    if isinstance(raw, Mapping):
        return {
            str(backend).strip().lower(): _names(families, f"policy.deny_families.{backend}")
            for backend, families in raw.items()
        }
    raise PolicyError("policy.deny_families must be a table of backend = [families].")


def _names(value: Any, key: str) -> frozenset[str]:
    if isinstance(value, str) or not isinstance(value, (list, tuple)):
        raise PolicyError(f"{key} must be a list of strings.")
    out = set()
    for item in value:
        if not isinstance(item, str) or not item.strip():
            raise PolicyError(f"{key} must be a list of non-empty strings.")
        out.add(item.strip().lower())
    return frozenset(out)


def _count(value: Any) -> int:
    """A whole, non-negative number of calls per window; anything else is a configuration error."""
    if isinstance(value, bool) or not isinstance(value, int):
        raise PolicyError("policy.min_calls_per_window must be a whole number of calls (0 turns the rule off).")
    if value < 0:
        raise PolicyError("policy.min_calls_per_window must not be negative (0 turns the rule off).")
    return value


def _fraction(value: Any) -> float:
    """A fraction of the largest pool of a backend, between 0 and 1; anything else is a configuration error."""
    message = "policy.min_relative_capacity must be a fraction between 0 and 1 (0 turns the rule off)."
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        raise PolicyError(message)
    number = float(value)
    if not 0.0 <= number <= 1.0:  # a NaN fails both comparisons, so it lands here too
        raise PolicyError(message)
    return number


def hard_policy_allows(backend: str, family: str) -> bool:
    allowed = HARD_POLICY.get(backend)
    if not allowed:
        return False
    fam = (family or "").strip().lower()
    if not fam or fam in (UNKNOWN_FAMILY, ANY_KNOWN_FAMILY):
        return False
    return ANY_KNOWN_FAMILY in allowed or fam in allowed


@dataclass(frozen=True)
class PreviousListing:
    """What the previous snapshot said, so a vanished model gets a state instead of silence.

    ``discovery`` gathers this from the stored snapshot; ``evaluate`` stays a pure function over facts. ``last_seen``
    maps a lower-case ref to the ISO date the model was last listed: the previous snapshot's own date for a model it
    still listed, and the date carried by a ``NOT_OFFERED`` row for a model that had already vanished.
    """

    taken_at: str                                              # ISO 8601 UTC of the previous snapshot
    models: tuple[ModelInfo, ...] = ()                          # the models it listed
    last_seen: Mapping[str, str] = field(default_factory=dict)  # ref (lower case) -> ISO date last seen


def not_offered_detail(last_seen: str) -> str:
    """The ``NOT_OFFERED`` row's detail, with the date the model was last seen so the next snapshot can age it."""
    return f"the backend no longer offers this model (last seen {last_seen})"


def last_seen_from_detail(detail: str) -> str | None:
    """The date a ``NOT_OFFERED`` detail carries, or None when the detail says nothing (an older format)."""
    found = _LAST_SEEN_RE.search(detail or "")
    return found.group(1) if found else None


def evaluate(
    discoveries: Iterable[Discovery],
    models: Iterable[ModelInfo],
    *,
    policy: UserPolicy | None = None,
    previous: PreviousListing | None = None,
    now: datetime | None = None,
    advisor_backend: str | None = None,
    write_modes: Mapping[str, WriteMode] | None = None,
    capacity: Mapping[str, Any] | None = None,
) -> list[EligibilityRow]:
    """One row per discovered model, plus a ``<backend>:*`` row for each backend that is not installed or lists no
    models, plus a ``NOT_OFFERED`` row for a model the previous snapshot listed that the current listing does not.

    ``advisor_backend`` is the ``[advisor] backend`` of config.toml (``None`` when the user named none) and
    ``write_modes`` what each backend reported as its ``Capabilities.write_mode``: together they decide whether a
    never-worker backend's models are ``ESCALATION`` (ADR 0012 §7) or ``ADVISOR_ONLY``, and together with the
    policy's ``spillover_backends`` whether they are regular candidates (ADR 0023 §1).

    ``capacity`` maps a quota pool to its measured capacity (``quota_capacity.PoolEstimate``): a pool far below the
    largest pool of its own backend, or below the absolute floor when one is set, excludes its models with
    ``QUOTA_TOO_SMALL`` (ADR 0023 §3). The pools of a backend are the ``quota_pool``s its models name; a pool the
    mapping does not name is unknown, and an unknown capacity excludes nothing.

    A measurement is no input: a model that passes every rule is ``ACTIVE`` whether it was measured or not
    (ADR 0024 §4).
    """
    policy = policy or UserPolicy()
    now = now or datetime.now(timezone.utc)
    by_backend = {d.backend.strip().lower(): d for d in discoveries}
    modes = {str(name).strip().lower(): mode for name, mode in (write_modes or {}).items()}
    advisor = (advisor_backend or "").strip().lower()
    pools = capacity or {}
    models = sorted(models, key=lambda m: m.ref)
    # The pools of each backend, as its own models name them: the largest of them is what the relative rule compares
    # a small pool with (ADR 0023 §3). A pool no model of the snapshot names is no backend's pool, and never the one a
    # pool is measured against.
    pools_of = _pools_by_backend(models)
    rows: list[EligibilityRow] = []
    for backend, disc in sorted(by_backend.items()):
        if not disc.installed:
            rows.append(EligibilityRow(ref=f"{backend}:*", state=Eligibility.EXCLUDED,
                                       reason=EligibilityReason.NOT_INSTALLED, detail="CLI not found"))
    with_models = {m.backend.strip().lower() for m in models}
    for backend, disc in sorted(by_backend.items()):
        if disc.installed and backend not in with_models:
            rows.append(_backend_row(backend, disc, policy))
    for model in models:
        disc = by_backend.get(model.backend.strip().lower())
        if disc is None or not disc.installed:
            continue  # covered by the backend row, or a model without a discovery is ignored
        rows.append(_row(model, disc, policy, advisor, modes, pools, pools_of))
    rows.extend(_not_offered_rows(by_backend, models, previous, now))
    return sorted(rows, key=lambda r: r.ref.lower())


def _not_offered_rows(
    by_backend: Mapping[str, Discovery],
    models: Iterable[ModelInfo],
    previous: PreviousListing | None,
    now: datetime,
) -> list[EligibilityRow]:
    """A vanished model keeps its row for ``NOT_OFFERED_DAYS`` days after it was last seen, then the row is dropped.

    Only a backend that is installed and logged in withdraws a model: a backend that is gone or logged out explains
    itself with its own row, and its models must not look withdrawn.

    A ref that was only one spelling of a model the backend still offers gets no row at all: a backend may list one
    provider model under two refs (vibe's built-in alias and the owner's own alias name the same ``name`` at the same
    ``thinking``), and when the listing settles on one of them the model was never withdrawn. ``ModelInfo.identity``
    is the comparison. Reporting it would raise a withdrawal notice for a model that is still offered.
    """
    if previous is None:
        return []
    current = {m.ref.strip().lower() for m in models}
    offered = {identity for model in models if (identity := model.identity) is not None}
    named = {str(model.ref).strip().lower(): model.identity for model in previous.models}
    rows: list[EligibilityRow] = []
    for ref, seen in sorted(previous.last_seen.items()):
        ref = ref.strip().lower()
        if not ref or ref in current:
            continue  # the model is offered again: it is evaluated normally, no withdrawn row
        if named.get(ref) in offered:
            continue  # the alias went, the model did not: it is still offered under the ref that stayed
        backend = ref.partition(":")[0]
        disc = by_backend.get(backend)
        if disc is None or not disc.installed or disc.logged_in is False:
            continue
        if _days_since(seen, now) > NOT_OFFERED_DAYS:
            continue  # the withdrawal is older than the retention: the row is dropped
        rows.append(EligibilityRow(ref=ref, state=Eligibility.EXCLUDED,
                                   reason=EligibilityReason.NOT_OFFERED, detail=not_offered_detail(seen)))
    return rows


def _days_since(day: str, now: datetime) -> int:
    """Days between an ISO date and ``now``; an unparsable date counts as today, so the row is kept, not lost."""
    try:
        then = date.fromisoformat(str(day)[:10])
    except ValueError:
        return 0
    return (now.astimezone(timezone.utc).date() - then).days


def _backend_row(backend: str, disc: Discovery, policy: UserPolicy) -> EligibilityRow:
    """An installed backend that lists no models still gets a row, so the table shows it and why it is not used."""
    ref = f"{backend}:*"
    if not HARD_POLICY.get(backend):
        return EligibilityRow(ref=ref, state=Eligibility.EXCLUDED, reason=EligibilityReason.HARD_POLICY,
                              detail=f"backend '{backend}' is not in the hard policy")
    if backend in policy.never_worker:
        return EligibilityRow(ref=ref, state=Eligibility.EXCLUDED, reason=EligibilityReason.ADVISOR_ONLY,
                              detail=f"backend '{backend}' is never a worker (user policy)")
    if disc.logged_in is False:
        return EligibilityRow(ref=ref, state=Eligibility.EXCLUDED, reason=EligibilityReason.NOT_LOGGED_IN,
                              detail=f"'{backend}' reports no login")
    return EligibilityRow(ref=ref, state=Eligibility.EXCLUDED, reason=EligibilityReason.UNMEASURED,
                          detail="installed, but it lists no models yet")


def spillover_backends(config: Mapping[str, Any] | None = None) -> frozenset[str]:
    """The backends ``[policy] spillover_backends`` marks as top-tier workers with a quota spillover (ADR 0023 §1).

    A setting, never a name in the code: the default is ``claude``, a user who takes it out of the list gets the
    ADR 0012 §7 behaviour back, and one the user adds is treated the same way. Without an explicit ``config`` the
    file is read; a configuration that cannot be read answers the default, because the rule only ever makes a
    candidate wait for quota — it never spends one.
    """
    from agi_maestro import paths

    try:
        table = config if config is not None else paths.load_config()
        return UserPolicy.from_config(table).spillover_backends
    except Exception:  # noqa: BLE001 - a broken config is discovery's error; it never widens what may run
        return frozenset(DEFAULT_SPILLOVER_BACKENDS)


def is_advisor_escalation(
    backend: str, advisor_backend: str | None, write_modes: Mapping[str, WriteMode] | None
) -> bool:
    """Whether a never-worker backend's models are escalation candidates (ADR 0012 §7).

    All three facts are needed: the backend is the configured advisor's, the user policy keeps it out of regular work
    (the caller checks that), and the backend can keep a write to the file tools. Anything else is ``ADVISOR_ONLY``.
    The caller also checks the user's denials and the login first: a denied model or family, and a logged-out CLI,
    are never ``ESCALATION``.
    """
    name = (backend or "").strip().lower()
    advisor = (advisor_backend or "").strip().lower()
    if not name or not advisor or name != advisor:
        return False
    mode = (write_modes or {}).get(name)
    try:
        return WriteMode(mode) is WriteMode.FILE_TOOLS
    except ValueError:
        return False


def _denial(policy: UserPolicy, backend: str, family: str, ref: str) -> tuple[EligibilityReason, str] | None:
    """The user policy's denial of a model, or ``None``: a denied family or model is never a candidate."""
    if family in policy.deny_families.get(backend, frozenset()):
        return EligibilityReason.USER_POLICY, f"family '{family}' is denied on '{backend}' (user policy)"
    if ref in policy.deny_models:
        return EligibilityReason.USER_POLICY, "model denied (user policy)"
    return None


def _row(
    model: ModelInfo,
    disc: Discovery,
    policy: UserPolicy,
    advisor_backend: str = "",
    write_modes: Mapping[str, WriteMode] | None = None,
    capacity: Mapping[str, Any] | None = None,
    pools_of: Mapping[str, Any] | None = None,
) -> EligibilityRow:
    backend, ref = model.backend, model.ref.lower()
    family = (model.family or "").strip().lower() or UNKNOWN_FAMILY

    def excluded(reason: EligibilityReason, detail: str) -> EligibilityRow:
        return EligibilityRow(ref=model.ref, state=Eligibility.EXCLUDED, reason=reason, detail=detail)

    if not hard_policy_allows(backend, family):
        return excluded(EligibilityReason.HARD_POLICY, f"family '{family}' is not allowed on backend '{backend}'")
    denial = _denial(policy, backend, family, ref)
    if backend in policy.never_worker:
        # A denial or a logged-out CLI wins over the escalation (ADR 0012 §7): the advisor's backend is never a
        # candidate the user excluded, and a CLI that reports no login cannot write at all.
        if denial is not None:
            return excluded(*denial)
        if disc.logged_in is False:
            return excluded(EligibilityReason.NOT_LOGGED_IN, f"'{backend}' reports no login")
        if is_advisor_escalation(backend, advisor_backend, write_modes):
            if not _is_spillover(backend, policy):
                return EligibilityRow(
                    ref=model.ref,
                    state=Eligibility.ESCALATION,
                    reason=EligibilityReason.ADVISOR_ESCALATION,
                    detail=(
                        f"the advisor's backend '{backend}' writes only as an escalation: never a regular candidate "
                        "(user policy)"
                    ),
                )
            # ADR 0023 §1: the spillover backends are regular candidates too — the router ranks them in the top
            # tiers and drops them to the quota spillover of ENTRY and STANDARD — so they fall through to the
            # ordinary rules below and become ACTIVE once the gate passed. The escalation dispatch still reads them
            # as its own candidates (dispatch_bridge.escalation_candidates), so no fix loses its escalation.
        else:
            return excluded(EligibilityReason.ADVISOR_ONLY, f"backend '{backend}' is never a worker (user policy)")
    if denial is not None:
        return excluded(*denial)
    if disc.logged_in is False:
        return excluded(EligibilityReason.NOT_LOGGED_IN, f"'{backend}' reports no login")
    plan = (disc.plan or "").strip().lower()
    if plan in FREE_PLANS and policy.free_plan != "allow":
        detail = f"'{backend}' runs on a free plan"
        if policy.free_plan == "exclude":
            return excluded(EligibilityReason.QUOTA_TOO_SMALL, detail)
        return EligibilityRow(ref=model.ref, state=Eligibility.RESERVE, reason=EligibilityReason.QUOTA_TOO_SMALL,
                              detail=detail + "; used only when no active model is left and the run allows reserves")
    too_small = _too_small_detail(model, policy, capacity, pools_of)
    if too_small is not None:
        return excluded(EligibilityReason.QUOTA_TOO_SMALL, too_small)
    return EligibilityRow(ref=model.ref, state=Eligibility.ACTIVE, reason=None, detail="")


def _is_spillover(backend: str, policy: UserPolicy) -> bool:
    """Whether a never-worker backend is a regular candidate as a top-tier worker with a quota spillover (ADR 0023).

    It is the policy's ``spillover_backends`` that decides, never a name in this module: a backend the user takes out
    of that list is a never-worker again, and one the user adds is treated the same way.
    """
    name = (backend or "").strip().lower()
    return bool(name) and name in {item.strip().lower() for item in policy.spillover_backends}


def pool_size_changes(
    snapshot: Any, policy: UserPolicy, capacity: Mapping[str, Any]
) -> tuple[frozenset[str], frozenset[str]]:
    """``(too small now, big enough now)``: the pools whose size rule (rule 6) answers otherwise than the snapshot says.

    Only the rows that rule decided are asked again: a model that is ACTIVE, and one that is excluded for its pool's
    size. A free plan is excluded with the same reason by rule 5, which no measurement changes.
    """
    models = {model.ref: model for model in snapshot.models}
    free = {str(item.backend).strip().lower() for item in snapshot.discoveries
            if (item.plan or "").strip().lower() in FREE_PLANS}
    pools_of = _pools_by_backend(snapshot.models)
    small: set[str] = set()
    enough: set[str] = set()
    for row in snapshot.eligibility:
        model = models.get(row.ref)
        if model is None or not str(model.quota_pool or "").strip():
            continue
        by_size = (row.state is Eligibility.EXCLUDED and row.reason is EligibilityReason.QUOTA_TOO_SMALL
                   and model.backend.strip().lower() not in free)
        if row.state is not Eligibility.ACTIVE and not by_size:
            continue
        now_small = _too_small_detail(model, policy, capacity, pools_of) is not None
        if now_small and not by_size:
            small.add(str(model.quota_pool).strip())
        elif by_size and not now_small:
            enough.add(str(model.quota_pool).strip())
    return frozenset(small), frozenset(enough)


def _pools_by_backend(models: Iterable[ModelInfo]) -> dict[str, set[str]]:
    """The quota pools each backend's models name."""
    pools: dict[str, set[str]] = {}
    for model in models:
        pool = str(model.quota_pool or "").strip()
        if pool:
            pools.setdefault(model.backend.strip().lower(), set()).add(pool)
    return pools


def _too_small_detail(
    model: ModelInfo,
    policy: UserPolicy,
    capacity: Mapping[str, Any] | None,
    pools_of: Mapping[str, Any] | None,
) -> str | None:
    """The exclusion of a pool measured at too few calls per window, or ``None`` (ADR 0023 §3).

    ``pools_of`` maps a backend to the pools its models name: the other pools of the model's own backend are what the
    relative rule compares it with. A model that names no pool is not judged, and neither is a pool nobody measured:
    the rule is decided from measurements, never from a name. ``0`` turns either rule off.
    """
    pool = str(model.quota_pool or "").strip()
    if not pool:
        return None
    if int(policy.min_calls_per_window) <= 0 and float(policy.min_relative_capacity) <= 0:
        return None
    estimate = (capacity or {}).get(pool)
    if estimate is None:
        return None
    from agi_maestro import quota_capacity

    siblings = (pools_of or {}).get(model.backend.strip().lower(), ())
    return quota_capacity.too_small_detail(
        estimate,
        backend=model.backend,
        other_pools=[name for name in siblings if name != pool],
        capacity=capacity or {},
        min_calls_per_window=int(policy.min_calls_per_window),
        min_relative_capacity=float(policy.min_relative_capacity),
    )
