"""The per-job budget for each quota pool (ADR 0015 §8).

ADR 0011 §8 left "a per-run budget (requests, tokens and cost per run, per quota pool, set in ``config.toml``)" to
phase 6; this is it. The budget is a *scope* (one Engine job, or one foreground CLI process) crossed with a *quota
pool* (the pool a candidate model draws from, as the router and the quota readers name it).

- **The scope.** An Engine job's scope is its ``job_id``: the ``_job`` child exports ``AGI_MAESTRO_BUDGET_SCOPE`` and
  every dispatch it makes is counted under it. A foreground CLI command that dispatches models gets its own scope id
  (``CLI-<stamp>-<hex>``), set once per process. The audit's verification counts under ``<scope>:verification``, so
  ``[budget.audit]`` and ``[budget.verification]`` are independent (ADR 0014 §5 keeps verification's share); a primary
  pass the audit budget refuses stops the audit before verification, and the job's resume re-runs only that pass.
- **The pool.** Every recorded dispatch stores the candidate's quota pool; when none is known, the backend name.
- **The kinds.** ``audit``, ``verification``, ``repair``, ``model_measure``, ``model_sync``, ``advisor_report`` and
  ``cli``. Each is a ``[budget.<kind>]`` table of pools, and ``"*"`` applies to every pool without its own entry.
- **What is counted.** ``model_dispatches`` rows of the scope and pool (requests, tokens and cost), and
  ``advisor_turns`` for ``advisor_report`` (one request per turn, its tokens and its cost). A skipped attempt and a
  refused one are not requests: nothing was sent.
- **Enforcement.** :func:`gate` builds the check the dispatcher runs before every dispatch. A dispatch that would
  cross a limit is not made; the result is ``DispatchStatus.BUDGET_EXHAUSTED``, which never falls back to another
  candidate of the same pool (a candidate of another pool may still be tried, exactly as a quota-exhausted pool is
  skipped). The refusal is recorded as a ``BUDGET_EXHAUSTED`` event and a notification, and a job turns it into
  ``NEEDS_ATTENTION`` naming the setting to raise. The foreground CLI exits 4 (refused by policy, ``docs/cli.md``).
- **The reservation for scarce models** (ADR 0016 §2) is the other side of the same coin: ``[quota.reserve]`` keeps
  a share of a pool's remaining window for the kinds that need it, and :func:`reserve_measurement` applies it to a
  measurement, which is postponed (:class:`agi_maestro.quota_reserve.ReservePostponed`) rather than failed.
"""

from __future__ import annotations

import math
import os
import secrets
import sqlite3
import threading
import uuid
from collections.abc import Callable, Mapping
from contextlib import closing
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

from agi_maestro import cli_exit, paths

# --- the kinds -------------------------------------------------------------------------------------------------------

KIND_AUDIT = "audit"
KIND_VERIFICATION = "verification"
KIND_REPAIR = "repair"
KIND_MODEL_MEASURE = "model_measure"
KIND_MODEL_SYNC = "model_sync"
KIND_ADVISOR_REPORT = "advisor_report"
KIND_CLI = "cli"

KINDS: tuple[str, ...] = (
    KIND_AUDIT,
    KIND_VERIFICATION,
    KIND_REPAIR,
    KIND_MODEL_MEASURE,
    KIND_MODEL_SYNC,
    KIND_ADVISOR_REPORT,
    KIND_CLI,
)

# The pool name that applies to every pool without its own entry.
WILDCARD = "*"

# The three limits of one pool, in the order a refusal names them.
LIMIT_KEYS: tuple[str, ...] = ("max_requests", "max_tokens", "max_cost_usd")

# --- the scope -------------------------------------------------------------------------------------------------------

# The Engine's `_job` child exports the job id here; a foreground CLI process gets its own id instead.
SCOPE_ENV = "AGI_MAESTRO_BUDGET_SCOPE"
# The job's kind, so a dispatch deep inside a handler counts under the right `[budget.<kind>]` table.
KIND_ENV = "AGI_MAESTRO_BUDGET_KIND"
# The suffix that keeps the audit's verification share separate from its discovery share (ADR 0014 §5).
VERIFICATION_SUFFIX = ":verification"

# The scope of this process, set once: a foreground command that dispatches models is one scope, not one per call.
_CLI_SCOPE: str | None = None
# Two threads of one process must never initialize two scopes: that would split one budget across two counters.
_CLI_SCOPE_LOCK = threading.Lock()

# --- the defaults ----------------------------------------------------------------------------------------------------

# Generous, and documented in `docs/cli.md`: an audit may spend 200 requests and $10 per pool, a measurement 400
# requests, and every other kind has no limit at all.
DEFAULT_LIMITS: dict[str, dict[str, dict[str, Any]]] = {
    KIND_AUDIT: {WILDCARD: {"max_requests": 200, "max_cost_usd": 10.0}},
    KIND_MODEL_MEASURE: {WILDCARD: {"max_requests": 400}},
    KIND_VERIFICATION: {},
    KIND_REPAIR: {},
    KIND_MODEL_SYNC: {},
    KIND_ADVISOR_REPORT: {},
    KIND_CLI: {},
}

# The dispatch statuses that are not requests: nothing was sent to a provider. The usage dashboard counts the same
# two, plus the in-flight reservation row below (ADR 0016 §2).
NOT_REQUESTS = ("SKIPPED", "BUDGET_EXHAUSTED")

# The dispatch status of an in-flight atomic budget reservation row in ``model_dispatches``.
PENDING_STATUS = "PENDING"
# A ``PENDING`` reservation without a known dispatch timeout expires after 2 hours.
STALE_RESERVATION_DEFAULT_SECONDS = 2 * 3600
# Margin added on top of a ``PENDING`` reservation's dispatch timeout before it is treated as stale.
STALE_RESERVATION_MARGIN_SECONDS = 300

_ACTIVE_PENDING_CLAUSE = (
    "(dispatch_status != ? OR ("
    "CASE WHEN reservation_timeout_seconds IS NOT NULL AND reservation_timeout_seconds > 0 "
    "THEN datetime(created_at, '+' || CAST(reservation_timeout_seconds + ? AS INTEGER) || ' seconds') > datetime('now') "
    "ELSE datetime(created_at, '+' || ? || ' seconds') > datetime('now') END))"
)
_ACTIVE_PENDING_PARAMS: tuple[Any, ...] = (
    PENDING_STATUS,
    STALE_RESERVATION_MARGIN_SECONDS,
    STALE_RESERVATION_DEFAULT_SECONDS,
)


class BudgetConfigError(ValueError):
    """``[budget]`` names an unknown kind or limit, or a value that is not a positive number."""


class BudgetExhausted(cli_exit.CliExit):
    """A dispatch was refused by the per-job budget: exit 4, refused by policy (``docs/cli.md``).

    A job handler turns it into ``NEEDS_ATTENTION`` with :attr:`command`; the foreground CLI lets it reach ``run()``,
    which reports the documented exit code.
    """

    code = cli_exit.REFUSED

    def __init__(self, message: str = "", *, command: str = "", decision: "BudgetDecision | None" = None) -> None:
        super().__init__(message)
        self.command = command
        self.decision = decision


# --- the settings ----------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class BudgetLimit:
    """One pool's limits: each is optional, and a missing one means no limit."""

    max_requests: int | None = None
    max_tokens: int | None = None
    max_cost_usd: float | None = None

    @property
    def is_unlimited(self) -> bool:
        return self.max_requests is None and self.max_tokens is None and self.max_cost_usd is None

    def to_dict(self) -> dict[str, Any]:
        return {
            "max_requests": self.max_requests,
            "max_tokens": self.max_tokens,
            "max_cost_usd": self.max_cost_usd,
        }

    def text(self) -> str:
        """The limits as one English phrase, for a refusal message."""
        parts: list[str] = []
        if self.max_requests is not None:
            parts.append(f"{self.max_requests} requests")
        if self.max_tokens is not None:
            parts.append(f"{self.max_tokens} tokens")
        if self.max_cost_usd is not None:
            parts.append(f"${self.max_cost_usd:g}")
        return ", ".join(parts) if parts else "no limit"


@dataclass(frozen=True)
class BudgetSettings:
    """``[budget]``: the limits of every kind, by pool (``"*"`` is the fallback of a kind)."""

    limits: Mapping[str, Mapping[str, BudgetLimit]] = field(default_factory=dict)

    def limit_for(self, kind: str, pool: str) -> BudgetLimit:
        """The limit of one pool: its own entry, else the kind's ``"*"``, else no limit."""
        pools = self.limits.get(str(kind)) or {}
        limit = pools.get(str(pool))
        if limit is not None:
            return limit
        return pools.get(WILDCARD) or BudgetLimit()

    def pools_for(self, kind: str) -> dict[str, BudgetLimit]:
        """Every pool the kind names, ``"*"`` included."""
        return dict(self.limits.get(str(kind)) or {})

    def to_dict(self) -> dict[str, dict[str, dict[str, Any]]]:
        return {
            kind: {pool: limit.to_dict() for pool, limit in sorted(pools.items())}
            for kind, pools in sorted(self.limits.items())
        }


def _positive_int(value: Any) -> int | None:
    """A positive integer, or ``None`` when the value is not one."""
    if isinstance(value, bool) or not isinstance(value, int):
        return None
    return value if value > 0 else None


def _positive_float(value: Any) -> float | None:
    """A positive finite number, or ``None`` when the value is not one."""
    if isinstance(value, bool) or not isinstance(value, (int, float)):
        return None
    number = float(value)
    if not math.isfinite(number) or number <= 0:
        return None
    return number


def _limit_from(values: Mapping[str, Any], *, strict: bool, where: str) -> BudgetLimit:
    """One pool's limits; ``strict`` refuses an unknown key or a value that is not positive."""
    unknown = sorted(str(key) for key in values if str(key) not in LIMIT_KEYS)
    if unknown and strict:
        raise BudgetConfigError(
            f"{where}: unknown key(s) {', '.join(unknown)}; the limits are {', '.join(LIMIT_KEYS)}."
        )
    requests = _positive_int(values.get("max_requests"))
    tokens = _positive_int(values.get("max_tokens"))
    cost = _positive_float(values.get("max_cost_usd"))
    if strict:
        for key, raw, parsed in (
            ("max_requests", values.get("max_requests"), requests),
            ("max_tokens", values.get("max_tokens"), tokens),
            ("max_cost_usd", values.get("max_cost_usd"), cost),
        ):
            if raw is not None and parsed is None:
                raise BudgetConfigError(f"{where}: {key} must be a positive number, got {raw!r}.")
    return BudgetLimit(max_requests=requests, max_tokens=tokens, max_cost_usd=cost)


def _budget_node(config: Mapping[str, Any] | None) -> Mapping[str, Any]:
    node = config.get("budget") if isinstance(config, Mapping) else None
    return node if isinstance(node, Mapping) else {}


def settings_from_config(config: Mapping[str, Any] | None = None) -> BudgetSettings:
    """``[budget]`` of ``config.toml``, with the defaults of ADR 0015 §8 for everything it does not set.

    Lenient on purpose: a dispatch must never fail because of a typo in the configuration. An unknown kind, an
    unknown limit key and a value that is not positive are dropped here; :func:`validate` is what reports them, and
    ``agimaestro budget show`` runs it. A pool whose every value was dropped keeps the kind's default, so a typo
    never widens a limit; an explicitly empty table (``[budget.audit."Gemini Models"]`` with nothing in it) does mean
    "no limit for this pool".
    """
    if config is None:
        try:
            config = paths.load_config()
        except Exception:  # noqa: BLE001 - a broken config file must not stop a dispatch
            config = {}
    limits: dict[str, dict[str, BudgetLimit]] = {
        kind: {pool: _limit_from(values, strict=False, where="") for pool, values in pools.items()}
        for kind, pools in DEFAULT_LIMITS.items()
    }
    for raw_kind, pools in _budget_node(config).items():
        kind = str(raw_kind).strip().lower()
        if kind not in KINDS or not isinstance(pools, Mapping):
            continue
        for raw_pool, values in pools.items():
            pool = str(raw_pool).strip()
            if not pool or not isinstance(values, Mapping):
                continue
            parsed = _limit_from(values, strict=False, where="")
            if parsed.is_unlimited and values:
                # Every value was dropped (a typo, a zero): a typo never widens a limit, so the default stays.
                continue
            limits.setdefault(kind, {})[pool] = parsed
    return BudgetSettings(limits={kind: dict(pools) for kind, pools in limits.items()})


def validate(config: Mapping[str, Any] | None = None) -> BudgetSettings:
    """``[budget]``, strictly: an unknown kind, an unknown limit key or a non-positive value raises.

    This is what ``agimaestro budget show`` runs before it prints anything, so a typo is reported instead of silently
    leaving a pool unlimited.
    """
    if config is None:
        config = paths.load_config()
    raw_budget = config.get("budget") if isinstance(config, Mapping) else None
    if raw_budget is not None and not isinstance(raw_budget, Mapping):
        raise BudgetConfigError(f"[budget]: expected a table of kinds, got {type(raw_budget).__name__}.")
    node = _budget_node(config)
    for raw_kind, pools in node.items():
        kind = str(raw_kind).strip().lower()
        if kind not in KINDS:
            raise BudgetConfigError(
                f"[budget.{raw_kind}]: unknown kind; the kinds are {', '.join(KINDS)}."
            )
        if not isinstance(pools, Mapping):
            raise BudgetConfigError(f"[budget.{kind}]: expected a table of pools, got {type(pools).__name__}.")
        for raw_pool, values in pools.items():
            pool = str(raw_pool).strip()
            if not pool:
                raise BudgetConfigError(f"[budget.{kind}]: a pool needs a name.")
            if not isinstance(values, Mapping):
                raise BudgetConfigError(
                    f'[budget.{kind}."{pool}"]: expected a table of limits, got {type(values).__name__}.'
                )
            _limit_from(values, strict=True, where=f'[budget.{kind}."{pool}"]')
    # The reservation for scarce models is a configuration section like any other (ADR 0016 §2): `budget show`
    # reports a bad `[quota.reserve]` with the reason, and a dispatch never fails because of it.
    from agi_maestro import quota_reserve

    quota_reserve.validate(config)
    return settings_from_config(config)


def limits_document(config: Mapping[str, Any] | None = None) -> dict[str, Any]:
    """The effective limits per kind and pool, as ``agimaestro budget show [--json]`` prints them."""
    settings = validate(config)
    return {
        "budget": settings.to_dict(),
        "kinds": list(KINDS),
        "limit_keys": list(LIMIT_KEYS),
        "config_path": str(paths.config_path()),
    }


# --- the scope and the pool ------------------------------------------------------------------------------------------

def scope_id(env: Mapping[str, str] | None = None) -> str:
    """The budget scope of this process: the job's id, else one id for the whole foreground command.

    The Engine's ``_job`` child exports ``AGI_MAESTRO_BUDGET_SCOPE``; a foreground CLI command that dispatches models
    gets ``CLI-<stamp>-<hex>``, set once per process so every dispatch of one command is one scope. The id is
    initialized under a lock: two threads that dispatch at once must count against one scope, never two.
    """
    global _CLI_SCOPE
    source = os.environ if env is None else env
    raw = str(source.get(SCOPE_ENV) or "").strip()
    if raw:
        return raw
    with _CLI_SCOPE_LOCK:
        if _CLI_SCOPE is None:
            stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
            _CLI_SCOPE = f"CLI-{stamp}-{secrets.token_hex(4)}"
        return _CLI_SCOPE


def reset_scope() -> None:
    """Forget the process's foreground scope (a test seam; a real process sets it once)."""
    global _CLI_SCOPE
    with _CLI_SCOPE_LOCK:
        _CLI_SCOPE = None


def scope_for(kind: str, env: Mapping[str, str] | None = None) -> str:
    """The scope a kind counts under: the process's scope, with the verification suffix for verification."""
    base = scope_id(env)
    return f"{base}{VERIFICATION_SUFFIX}" if str(kind) == KIND_VERIFICATION else base


def current_kind(env: Mapping[str, str] | None = None) -> str:
    """The kind this process dispatches under: the job's kind, else ``cli``."""
    source = os.environ if env is None else env
    raw = str(source.get(KIND_ENV) or "").strip().lower()
    return raw if raw in KINDS else KIND_CLI


def measurement_kind(env: Mapping[str, str] | None = None) -> str:
    """The kind a measurement dispatch counts under: the job's own model kind, else ``model_measure``."""
    kind = current_kind(env)
    return kind if kind in (KIND_MODEL_MEASURE, KIND_MODEL_SYNC) else KIND_MODEL_MEASURE


def pool_for_candidate(candidate: Any) -> str:
    """The quota pool of a dispatcher candidate: its ``ModelInfo.quota_pool``, else its backend name."""
    info = getattr(candidate, "info", None)
    pool = str(getattr(info, "quota_pool", "") or "").strip()
    if pool:
        return pool
    backend = str(getattr(info, "backend", "") or "").strip()
    if backend:
        return backend
    return str(getattr(candidate, "ref", "") or "").partition(":")[0].strip() or "unknown"


def pool_for_backend(db_path: Path | str | None, backend: str, model: str | None = None) -> str:
    """The pool of a backend (and its model alias), from the latest discovery snapshot, else the backend name.

    An advisor turn names no candidate, so its pool is resolved here: ``<backend>:<model>`` in the latest snapshot
    when the snapshot knows it, and the backend name otherwise.
    """
    name = str(backend or "").strip()
    alias = str(model or "").strip()
    if db_path is not None and Path(db_path).is_file() and (name or ":" in alias) and alias:
        try:
            from agi_maestro.discovery import latest_snapshot

            snapshot = latest_snapshot(Path(db_path))
            wanted = alias.lower() if ":" in alias else f"{name}:{alias}".lower()
            for info in (snapshot.models if snapshot is not None else ()):
                if str(info.ref).strip().lower() == wanted and str(info.quota_pool or "").strip():
                    return str(info.quota_pool).strip()
        except Exception:  # noqa: BLE001 - a snapshot that cannot be read leaves the backend name
            pass
    return name or (alias.partition(":")[0].strip() if ":" in alias else "") or "unknown"


# --- the usage -------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class Usage:
    """What one scope already spent in one pool."""

    requests: int = 0
    tokens: int = 0
    cost_usd: float = 0.0

    def to_dict(self) -> dict[str, Any]:
        return {"requests": self.requests, "tokens": self.tokens, "cost_usd": round(self.cost_usd, 6)}

    def text(self) -> str:
        return f"{self.requests} requests, {self.tokens} tokens and ${self.cost_usd:.2f}"


def _query(db_path: Path | str | None, sql: str, params: tuple[Any, ...]) -> Usage:
    """One ``(count, tokens, cost)`` row, or an empty usage when the database or the table is not there."""
    if db_path is None or not Path(db_path).is_file():
        return Usage()
    try:
        with closing(sqlite3.connect(Path(db_path), timeout=30)) as conn:
            row = conn.execute(sql, params).fetchone()
    except sqlite3.Error:
        return Usage()
    if row is None:
        return Usage()
    return Usage(requests=int(row[0] or 0), tokens=int(row[1] or 0), cost_usd=float(row[2] or 0.0))


def usage_for(db_path: Path | str | None, *, kind: str, scope: str, pool: str) -> Usage:
    """The scope's recorded usage in one pool: ``model_dispatches``, or ``advisor_turns`` for ``advisor_report``.

    A skipped attempt and a refused one are not requests: nothing was sent to a provider, so neither counts.
    """
    if str(kind) == KIND_ADVISOR_REPORT:
        return _query(
            db_path,
            "SELECT COUNT(*), COALESCE(SUM(total_tokens), 0), COALESCE(SUM(cost_usd), 0) "
            "FROM advisor_turns WHERE budget_scope_id=? AND COALESCE(quota_pool, '')=?",
            (str(scope), str(pool)),
        )
    placeholders = ", ".join("?" for _ in NOT_REQUESTS)
    return _query(
        db_path,
        "SELECT COUNT(*), COALESCE(SUM(total_tokens), 0), COALESCE(SUM(cost_usd), 0) "
        f"FROM model_dispatches WHERE budget_scope_id=? AND COALESCE(quota_pool, '')=? "
        f"AND budget_kind=? AND dispatch_status NOT IN ({placeholders}) "
        f"AND {_ACTIVE_PENDING_CLAUSE}",
        (str(scope), str(pool), str(kind), *NOT_REQUESTS, *_ACTIVE_PENDING_PARAMS),
    )


def usage_by_pool(db_path: Path | str | None, *, kind: str, scope: str) -> dict[str, Usage]:
    """Every pool the scope recorded usage in, for one kind."""
    if db_path is None or not Path(db_path).is_file():
        return {}
    if str(kind) == KIND_ADVISOR_REPORT:
        sql = (
            "SELECT COALESCE(quota_pool, ''), COUNT(*), COALESCE(SUM(total_tokens), 0), "
            "COALESCE(SUM(cost_usd), 0) FROM advisor_turns WHERE budget_scope_id=? GROUP BY 1"
        )
        params: tuple[Any, ...] = (str(scope),)
    else:
        placeholders = ", ".join("?" for _ in NOT_REQUESTS)
        sql = (
            "SELECT COALESCE(quota_pool, ''), COUNT(*), COALESCE(SUM(total_tokens), 0), "
            "COALESCE(SUM(cost_usd), 0) FROM model_dispatches WHERE budget_scope_id=? "
            f"AND budget_kind=? AND dispatch_status NOT IN ({placeholders}) "
            f"AND {_ACTIVE_PENDING_CLAUSE} GROUP BY 1"
        )
        params = (str(scope), str(kind), *NOT_REQUESTS, *_ACTIVE_PENDING_PARAMS)
    try:
        with closing(sqlite3.connect(Path(db_path), timeout=30)) as conn:
            rows = conn.execute(sql, params).fetchall()
    except sqlite3.Error:
        return {}
    return {
        str(row[0]): Usage(requests=int(row[1] or 0), tokens=int(row[2] or 0), cost_usd=float(row[3] or 0.0))
        for row in rows
        if str(row[0])
    }


def usage_document(
    db_path: Path | str | None,
    *,
    scope: str,
    kind: str,
    settings: BudgetSettings | None = None,
) -> dict[str, Any]:
    """One scope's usage per pool against its limits: what ``jobs show`` and ``GET /jobs/<id>`` print.

    The pools are the ones with usage and the ones the kind names a specific limit for (excluding ``"*"``);
    the wildcard fallback limit, when configured, is reported separately under ``default_limits``.
    """
    resolved = settings if settings is not None else settings_from_config()
    used = usage_by_pool(db_path, kind=kind, scope=scope)
    configured_pools = resolved.pools_for(kind)
    wildcard_limit = configured_pools.get(WILDCARD)
    pools = sorted((set(used) | set(configured_pools)) - {WILDCARD})
    return {
        "scope": str(scope),
        "kind": str(kind),
        "pools": [
            {
                "pool": pool,
                "requests": used.get(pool, Usage()).requests,
                "tokens": used.get(pool, Usage()).tokens,
                "cost_usd": round(used.get(pool, Usage()).cost_usd, 6),
                "limits": resolved.limit_for(kind, pool).to_dict(),
            }
            for pool in pools
        ],
        "default_limits": wildcard_limit.to_dict() if wildcard_limit is not None else None,
    }


# --- the check -------------------------------------------------------------------------------------------------------

@dataclass(frozen=True)
class BudgetDecision:
    """One pre-dispatch check: whether the dispatch may be made, and why not when it may not."""

    allowed: bool
    kind: str
    scope: str
    pool: str
    limit: BudgetLimit
    usage: Usage
    reason: str = ""
    setting: str = ""
    limit_key: str = ""

    def to_dict(self) -> dict[str, Any]:
        return {
            "allowed": self.allowed,
            "kind": self.kind,
            "scope": self.scope,
            "pool": self.pool,
            "limit": self.limit.to_dict(),
            "usage": self.usage.to_dict(),
            "reason": self.reason,
            "setting": self.setting,
        }


def _crossed(limit: BudgetLimit, usage: Usage) -> tuple[str, str] | None:
    """The first limit this dispatch would cross, as ``(key, setting-suffix)``, or ``None``.

    The dispatch itself is counted as one request; its tokens and cost are unknown until it runs, so those two are
    compared against what the scope already spent (reaching the limit stops the next dispatch).
    """
    if limit.max_requests is not None and usage.requests + 1 > limit.max_requests:
        return "max_requests", f"max_requests = {limit.max_requests}"
    if limit.max_tokens is not None and usage.tokens >= limit.max_tokens:
        return "max_tokens", f"max_tokens = {limit.max_tokens}"
    if limit.max_cost_usd is not None and usage.cost_usd >= limit.max_cost_usd:
        return "max_cost_usd", f"max_cost_usd = {limit.max_cost_usd:g}"
    return None


def setting_name(kind: str, pool: str, key: str) -> str:
    """The configuration setting a refusal names: ``[budget.audit."Gemini Models"] max_requests``."""
    return f'[budget.{kind}."{pool}"] {key}'


@dataclass
class Reservation:
    """One atomic in-flight budget reservation row in ``model_dispatches``.

    Held across a single model dispatch so concurrent dispatches in the same ``(scope, pool)`` cannot pass the
    pre-dispatch check simultaneously and overspend the limit. Completed by :func:`record_dispatch` or removed by
    :func:`release` when the dispatch ends (including on exceptions).
    """

    db_path: Path
    dispatch_id: str
    released: bool = False
    _lock: threading.Lock = field(default_factory=threading.Lock, repr=False, compare=False)


def _usage_on_conn(conn: sqlite3.Connection, *, kind: str, scope: str, pool: str) -> Usage:
    """Query usage on an already-open connection (used inside ``BEGIN IMMEDIATE`` for atomic reservations)."""
    if str(kind) == KIND_ADVISOR_REPORT:
        row = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(total_tokens), 0), COALESCE(SUM(cost_usd), 0) "
            "FROM advisor_turns WHERE budget_scope_id=? AND COALESCE(quota_pool, '')=?",
            (str(scope), str(pool)),
        ).fetchone()
    else:
        placeholders = ", ".join("?" for _ in NOT_REQUESTS)
        row = conn.execute(
            "SELECT COUNT(*), COALESCE(SUM(total_tokens), 0), COALESCE(SUM(cost_usd), 0) "
            f"FROM model_dispatches WHERE budget_scope_id=? AND COALESCE(quota_pool, '')=? "
            f"AND budget_kind=? AND dispatch_status NOT IN ({placeholders}) "
            f"AND {_ACTIVE_PENDING_CLAUSE}",
            (str(scope), str(pool), str(kind), *NOT_REQUESTS, *_ACTIVE_PENDING_PARAMS),
        ).fetchone()
    if row is None:
        return Usage()
    return Usage(requests=int(row[0] or 0), tokens=int(row[1] or 0), cost_usd=float(row[2] or 0.0))


def _build_decision(
    *,
    kind: str,
    scope: str,
    pool: str,
    limit: BudgetLimit,
    usage: Usage,
) -> BudgetDecision:
    crossed = _crossed(limit, usage)
    if crossed is None:
        return BudgetDecision(
            allowed=True, kind=str(kind), scope=str(scope), pool=str(pool), limit=limit, usage=usage
        )
    key, _value = crossed
    setting = setting_name(kind, pool, key)
    reason = (
        f"the {kind} budget for pool {pool!r} is exhausted: {usage.text()} used against "
        f"{limit.text()}; raise {setting}"
    )
    return BudgetDecision(
        allowed=False,
        kind=str(kind),
        scope=str(scope),
        pool=str(pool),
        limit=limit,
        usage=usage,
        reason=reason,
        setting=setting,
        limit_key=key,
    )


def preview(
    db_path: Path | str | None,
    *,
    kind: str,
    pool: str,
    scope: str | None = None,
    settings: BudgetSettings | None = None,
    config: Mapping[str, Any] | None = None,
) -> BudgetDecision:
    """Whether one more dispatch may be made in ``pool`` under ``kind``, writing nothing.

    It is the decision :func:`check` answers, without the ``BUDGET_EXHAUSTED`` event and the notification a refusal
    records: a GUI preview runs before the owner confirms, so it must leave no trace of a dispatch that never
    happened (ADR 0019 §2.7).
    """
    resolved = settings if settings is not None else settings_from_config(config)
    resolved_scope = str(scope) if scope else scope_for(kind)
    limit = resolved.limit_for(kind, pool)
    usage = usage_for(db_path, kind=kind, scope=resolved_scope, pool=pool)
    return _build_decision(kind=kind, scope=resolved_scope, pool=pool, limit=limit, usage=usage)


def check(
    db_path: Path | str | None,
    *,
    kind: str,
    pool: str,
    scope: str | None = None,
    settings: BudgetSettings | None = None,
    config: Mapping[str, Any] | None = None,
    project_key: str | None = None,
    notify_user: bool = True,
) -> BudgetDecision:
    """Whether one more dispatch may be made in ``pool`` under ``kind``, and the refusal when it may not.

    The usage is read from the database, so the check is the same for a job, a foreground command and a test. A
    refusal records the ``BUDGET_EXHAUSTED`` event and the notification; neither ever raises.
    """
    decision = preview(
        db_path, kind=kind, pool=pool, scope=scope, settings=settings, config=config
    )
    if not decision.allowed:
        _record_exhausted(db_path, decision, project_key=project_key, notify_user=notify_user)
    return decision


def release(reservation: Reservation | None) -> None:
    """Remove an uncompleted ``PENDING`` reservation row from ``model_dispatches`` (idempotent, never raises)."""
    if reservation is None:
        return
    with reservation._lock:
        if reservation.released:
            return
        reservation.released = True
    try:
        if not reservation.db_path.is_file():
            return
        with closing(sqlite3.connect(reservation.db_path, timeout=30)) as conn:
            conn.execute("PRAGMA busy_timeout=30000")
            conn.execute(
                "DELETE FROM model_dispatches WHERE dispatch_id=? AND dispatch_status=?",
                (reservation.dispatch_id, PENDING_STATUS),
            )
            conn.commit()
    except sqlite3.Error:
        return


def clear_pending_reservations(db_path: Path | str | None, *, scope: str) -> int:
    """Delete leftover ``PENDING`` reservation rows for ``scope`` (and its verification scope) at job start."""
    if db_path is None or not Path(db_path).is_file() or not str(scope).strip():
        return 0
    base = str(scope).strip()
    scopes = (base,) if base.endswith(VERIFICATION_SUFFIX) else (base, f"{base}{VERIFICATION_SUFFIX}")
    placeholders = ", ".join("?" for _ in scopes)
    try:
        with closing(sqlite3.connect(Path(db_path), timeout=30)) as conn:
            conn.execute("PRAGMA busy_timeout=30000")
            cur = conn.execute(
                f"DELETE FROM model_dispatches WHERE dispatch_status=? AND budget_scope_id IN ({placeholders})",
                (PENDING_STATUS, *scopes),
            )
            conn.commit()
            return int(cur.rowcount or 0)
    except sqlite3.Error:
        return 0


def reserve(
    db_path: Path | str | None,
    *,
    kind: str,
    pool: str,
    scope: str | None = None,
    model_ref: str = "pending",
    task_type: str = "PENDING",
    timeout_seconds: float | int | None = None,
    settings: BudgetSettings | None = None,
    config: Mapping[str, Any] | None = None,
    project_key: str | None = None,
    notify_user: bool = True,
) -> tuple[BudgetDecision, Reservation | None]:
    """Atomically check usage (including ``PENDING`` rows) and reserve one slot in ``BEGIN IMMEDIATE``.

    Prevents parallel dispatches of the same ``(scope, pool)`` from passing the pre-dispatch check simultaneously
    and overspending the limit. The caller must remove the reservation via :func:`release` (or pass it to
    :func:`record_dispatch`) when the dispatch finishes or raises. If the atomic reservation cannot be written to
    the database, this fails closed by raising :class:`BudgetExhausted` instead of falling back to a non-atomic
    check.
    """
    if db_path is None or not Path(db_path).is_file() or str(kind) == KIND_ADVISOR_REPORT:
        return (
            check(
                db_path,
                kind=kind,
                pool=pool,
                scope=scope,
                settings=settings,
                config=config,
                project_key=project_key,
                notify_user=notify_user,
            ),
            None,
        )
    resolved = settings if settings is not None else settings_from_config(config)
    resolved_scope = str(scope) if scope else scope_for(kind)
    limit = resolved.limit_for(kind, pool)
    stored_timeout = _positive_float(timeout_seconds)
    db_file = Path(db_path)
    dispatch_id = f"res-{uuid.uuid4().hex[:12]}"
    try:
        with closing(sqlite3.connect(db_file, timeout=30, isolation_level=None)) as conn:
            conn.execute("PRAGMA busy_timeout=30000")
            conn.execute("BEGIN IMMEDIATE")
            try:
                usage = _usage_on_conn(conn, kind=kind, scope=resolved_scope, pool=pool)
                decision = _build_decision(kind=kind, scope=resolved_scope, pool=pool, limit=limit, usage=usage)
                if not decision.allowed:
                    conn.execute("ROLLBACK")
                else:
                    conn.execute(
                        """INSERT INTO model_dispatches(
                               dispatch_id, task_type, task_risk, requested_model,
                               model_identity_source, model_attestation_status, routing_policy_version,
                               dispatch_status, budget_scope_id, quota_pool, budget_kind,
                               reservation_timeout_seconds, project_key)
                           VALUES(?, ?, 'NORMAL', ?, 'UNVERIFIED', 'MODEL_ATTESTATION_INCOMPLETE',
                                  '1.0.0-task-model-policy', ?, ?, ?, ?, ?, ?)""",
                        (
                            dispatch_id,
                            str(task_type or "PENDING"),
                            str(model_ref or "pending"),
                            PENDING_STATUS,
                            resolved_scope,
                            str(pool),
                            str(kind),
                            stored_timeout,
                            str(project_key) if project_key else None,
                        ),
                    )
                    conn.execute("COMMIT")
                    return decision, Reservation(db_path=db_file, dispatch_id=dispatch_id)
            except Exception:
                if conn.in_transaction:
                    conn.execute("ROLLBACK")
                raise
    except sqlite3.Error as exc:
        reason = f"budget store unavailable: {exc}"
        decision = BudgetDecision(
            allowed=False,
            kind=str(kind),
            scope=resolved_scope,
            pool=str(pool),
            limit=limit,
            usage=Usage(),
            reason=reason,
            setting="",
            limit_key="",
        )
        raise BudgetExhausted(reason, decision=decision) from exc
    _record_exhausted(db_path, decision, project_key=project_key, notify_user=notify_user)
    return decision, None


def _record_exhausted(
    db_path: Path | str | None,
    decision: BudgetDecision,
    *,
    project_key: str | None,
    notify_user: bool,
) -> None:
    """Record the ``BUDGET_EXHAUSTED`` event and notify the user; neither ever raises (ADR 0015 §6, §8)."""
    if db_path is None or not Path(db_path).is_file():
        return
    project = str(project_key or "_engine")
    details = {
        "scope": decision.scope,
        "pool": decision.pool,
        "kind": decision.kind,
        "limit": decision.limit.to_dict(),
        "usage": decision.usage.to_dict(),
        "setting": decision.setting,
    }
    try:
        from agi_maestro.db import connect, record_event

        with connect(Path(db_path)) as conn:
            record_event(conn, "BUDGET_EXHAUSTED", project_key=project, details=details, level="WARNING")
            conn.commit()
    except Exception:  # noqa: BLE001 - the refusal stands whether or not the event was written
        pass
    if not notify_user:
        return
    try:
        from agi_maestro import notifications

        notifications.notify(
            db_path,
            event=notifications.BUDGET_EXHAUSTED,
            project_key=project,
            severity=notifications.ERROR,
            title=(
                f"The {decision.kind} budget for pool {decision.pool} is exhausted: "
                f"{decision.usage.text()} used against {decision.limit.text()}"
            ),
            ids={"budget_scope": decision.scope, "pool": decision.pool},
            link=None,
            payload={"setting": decision.setting, "kind": decision.kind},
        )
    except Exception:  # noqa: BLE001 - a notification never changes the refusal
        return


def attention(decision: BudgetDecision) -> tuple[str, str]:
    """The ``needs_attention`` pair of a refusal: the reason, and the command that names the setting to raise."""
    return decision.reason, f"raise {decision.setting} in {paths.config_path()}"


def attention_for(exc: "BudgetExhausted") -> tuple[str, str]:
    """The ``needs_attention`` pair of a raised refusal, for a job handler that caught one."""
    return str(exc), exc.command or f"raise the [budget] limit in {paths.config_path()}"


class _BudgetGate:
    """Callable pre-dispatch gate with atomic slot reservation for :class:`~agi_maestro.dispatcher.Dispatcher`."""

    def __init__(
        self,
        db_path: Path | str | None,
        *,
        kind: str,
        settings: BudgetSettings,
        project_key: str | None,
        notify_user: bool,
    ) -> None:
        self._db_path = db_path
        self._kind = kind
        self._settings = settings
        self._project_key = project_key
        self._notify_user = notify_user

    def __call__(self, _task: Any, candidate: Any) -> BudgetDecision | None:
        decision = check(
            self._db_path,
            kind=self._kind,
            pool=pool_for_candidate(candidate),
            settings=self._settings,
            project_key=self._project_key,
            notify_user=self._notify_user,
        )
        return None if decision.allowed else decision

    def reserve(self, task: Any, candidate: Any) -> tuple[BudgetDecision | None, Callable[[], None]]:
        task_type = getattr(getattr(task, "task_type", None), "value", None) or "PENDING"
        model_ref = str(getattr(candidate, "ref", "") or "pending")
        timeout_seconds = getattr(task, "timeout_seconds", None)
        decision, reservation = reserve(
            self._db_path,
            kind=self._kind,
            pool=pool_for_candidate(candidate),
            model_ref=model_ref,
            task_type=str(task_type),
            timeout_seconds=timeout_seconds,
            settings=self._settings,
            project_key=self._project_key,
            notify_user=self._notify_user,
        )
        if not decision.allowed:
            return decision, lambda: None
        return None, lambda: release(reservation)


def gate(
    db_path: Path | str | None,
    kind: str | None = None,
    *,
    project_key: str | None = None,
    settings: BudgetSettings | None = None,
    config: Mapping[str, Any] | None = None,
    notify_user: bool = True,
) -> Callable[[Any, Any], BudgetDecision | None]:
    """The pre-dispatch check the dispatcher runs before every dispatch (ADR 0015 §8).

    It returns ``None`` when the dispatch may be made, and the :class:`BudgetDecision` of the refusal when it may
    not. The settings are read once, when the gate is built, so one pass cannot see two different ``[budget]``
    tables. The returned gate also exposes :meth:`_BudgetGate.reserve` so the dispatcher reserves one slot
    atomically before running the backend.
    """
    resolved_kind = str(kind) if kind else current_kind()
    resolved = settings if settings is not None else settings_from_config(config)
    return _BudgetGate(
        db_path,
        kind=resolved_kind,
        settings=resolved,
        project_key=project_key,
        notify_user=notify_user,
    )


def exhausted_decision(outcome: Any) -> BudgetDecision | None:
    """The refusal a dispatcher outcome carries, or ``None`` when it was not a budget refusal.

    A handler reads this to turn the outcome into ``NEEDS_ATTENTION`` naming the setting to raise.
    """
    result = getattr(outcome, "result", None)
    status = getattr(result, "status", None)
    label = str(getattr(status, "value", status) or "").strip().upper()
    if label != "BUDGET_EXHAUSTED":
        return None
    details = getattr(result, "details", None) or {}
    limit = details.get("limit") if isinstance(details, Mapping) else None
    usage = details.get("usage") if isinstance(details, Mapping) else None
    return BudgetDecision(
        allowed=False,
        kind=str(details.get("kind") or ""),
        scope=str(details.get("scope") or ""),
        pool=str(details.get("pool") or ""),
        limit=BudgetLimit(
            max_requests=(limit or {}).get("max_requests"),
            max_tokens=(limit or {}).get("max_tokens"),
            max_cost_usd=(limit or {}).get("max_cost_usd"),
        ),
        usage=Usage(
            requests=int((usage or {}).get("requests") or 0),
            tokens=int((usage or {}).get("tokens") or 0),
            cost_usd=float((usage or {}).get("cost_usd") or 0.0),
        ),
        reason=str(getattr(result, "error_message", "") or ""),
        setting=str(details.get("setting") or ""),
    )


def check_measurement(db_path: Path | str, *, backend: str, model: str | None = None) -> str:
    """Check the measurement budget before one direct dispatch, and return the pool it counts under.

    ``model_benchmarks``, ``model_probes``, ``model_research`` and ``model_evidence`` call ``backend.dispatch``
    directly, so they ask this first: a dispatch that would cross ``[budget.model_measure]`` (or
    ``[budget.model_sync]`` inside that job) raises :class:`BudgetExhausted` instead of being made.
    """
    pool = pool_for_backend(db_path, backend, model)
    decision = check(db_path, kind=measurement_kind(), pool=pool)
    if not decision.allowed:
        reason, command = attention(decision)
        raise BudgetExhausted(reason, command=command, decision=decision)
    return pool


def reserve_measurement(
    db_path: Path | str,
    *,
    backend: str,
    model: str | None = None,
    model_ref: str | None = None,
) -> tuple[str, Reservation | None]:
    """Atomically reserve one measurement dispatch slot, returning ``(pool, reservation)``.

    Raises :class:`BudgetExhausted` when the pool's measurement budget is exhausted, and
    :class:`agi_maestro.quota_reserve.ReservePostponed` when the pool is reserved for other budget kinds and its
    remaining window is at or below the reserve (ADR 0016 §2): a measurement the reserve skips is postponed, never
    failed. The caller must release ``reservation`` in a ``finally`` block or pass it to
    :func:`record_measurement`.
    """
    pool = pool_for_backend(db_path, backend, model)
    from agi_maestro import quota_reserve

    pool_reserve = quota_reserve.settings_from_config().for_pool(pool)
    if pool_reserve is not None and not pool_reserve.covers(measurement_kind()):
        reason = quota_reserve.skip_reason(pool_reserve, quota_reserve.window_reading(db_path, pool))
        if reason is not None:
            raise quota_reserve.ReservePostponed(reason)
    resolved_ref = str(model_ref or (model if model and ":" in str(model) else f"{backend}:{model or ''}"))
    decision, reservation = reserve(
        db_path,
        kind=measurement_kind(),
        pool=pool,
        model_ref=resolved_ref,
        task_type="MODEL_MEASUREMENT",
    )
    if not decision.allowed:
        reason, command = attention(decision)
        raise BudgetExhausted(reason, command=command, decision=decision)
    return pool, reservation


def record_measurement(
    db_path: Path | str,
    *,
    pool: str,
    model_ref: str,
    result: Any,
    duration_seconds: float = 0.0,
    reservation: Reservation | None = None,
) -> None:
    """Record one direct measurement dispatch, so the budget counts what it spent."""
    record_dispatch(
        db_path,
        kind=measurement_kind(),
        pool=pool,
        model_ref=model_ref,
        result=result,
        duration_seconds=duration_seconds,
        reservation=reservation,
    )


def record_dispatch(
    db_path: Path | str,
    *,
    kind: str,
    pool: str,
    model_ref: str,
    result: Any,
    duration_seconds: float = 0.0,
    scope: str | None = None,
    task_type: str = "MODEL_MEASUREMENT",
    reservation: Reservation | None = None,
    project_key: str | None = None,
) -> str | None:
    """Record one dispatch made outside the dispatcher, so the budget can count it.

    ``model_benchmarks``, ``model_probes``, ``model_research``, ``model_evidence`` and routed direct dispatches
    write their own ``model_dispatches`` row here: the scope, the pool, the tokens and the cost are what the budget
    counts. When ``reservation`` is supplied, its ``PENDING`` row is replaced atomically in the same transaction.
    A database that cannot be written never fails the caller.

    ``project_key`` is the project the dispatch was made for, when the caller knows one (ADR 0016 §2): a
    measurement belongs to no project, so it stays NULL and the dashboard counts it as unattributed.
    """
    if db_path is None or not Path(db_path).is_file():
        return None
    from agi_maestro.db import connect

    dispatch_id = f"disp-{uuid.uuid4().hex[:12]}"
    status = str(getattr(getattr(result, "status", None), "value", "") or "FAILED")
    attestation = getattr(result, "attestation", None)
    try:
        with connect(Path(db_path)) as conn:
            if reservation is not None:
                conn.execute(
                    "DELETE FROM model_dispatches WHERE dispatch_id=? AND dispatch_status=?",
                    (reservation.dispatch_id, PENDING_STATUS),
                )
            conn.execute(
                """INSERT INTO model_dispatches(
                       dispatch_id, task_type, task_risk, requested_model, observed_model,
                       model_identity_source, model_attestation_status, routing_policy_version,
                       input_tokens, output_tokens, thinking_tokens, total_tokens, execution_duration,
                       error_code, error_message, dispatch_status, budget_scope_id, quota_pool,
                       budget_kind, backend, family, attestation_level, cost_usd, project_key)
                   VALUES(?, ?, 'NORMAL', ?, ?, ?, ?, '1.0.0-task-model-policy',
                          ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)""",
                (
                    dispatch_id,
                    str(task_type or "MODEL_MEASUREMENT"),
                    str(model_ref),
                    getattr(result, "observed_model", None),
                    str(getattr(attestation, "value", "") or "UNVERIFIED"),
                    str(getattr(attestation, "value", "") or "MODEL_ATTESTATION_INCOMPLETE"),
                    int(getattr(result, "input_tokens", 0) or 0),
                    int(getattr(result, "output_tokens", 0) or 0),
                    int(getattr(result, "thinking_tokens", 0) or 0),
                    int(getattr(result, "total_tokens", 0) or 0),
                    float(duration_seconds or 0.0),
                    None if status == "OK" else status,
                    str(getattr(result, "error_message", "") or "")[:500] or None,
                    status,
                    str(scope) if scope else scope_for(kind),
                    str(pool),
                    str(kind),
                    str(model_ref).partition(":")[0],
                    str(getattr(result, "observed_family", "") or ""),
                    str(getattr(attestation, "value", "") or "") or None,
                    getattr(result, "cost_usd", None),
                    str(project_key) if project_key else None,
                ),
            )
            conn.commit()
        if reservation is not None:
            with reservation._lock:
                reservation.released = True
    except sqlite3.Error:
        return None
    try:
        from agi_maestro import model_identity

        model_identity.record_from_result(db_path, model_ref, result, dispatch_status=status)
    except Exception:  # noqa: BLE001 - recording the model identity must never fail the dispatch
        pass
    return dispatch_id
