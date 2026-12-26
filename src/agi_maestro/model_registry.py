"""AGI Maestro — host/backend-aware model registry and routing table.

This module is the single source of truth for *which* concrete model may be dispatched.
``model_policy.route_model`` decides the *routing tier* of a task (deterministic, evidence-gated);
this module maps tiers to models through an approved routing table and enforces hard rules
that no routing table, research result or approval can override.

Design (kept deliberately open for later phases):

* **Host application** — retired (ADR 0011 §4): the client the auditor is installed for no longer decides which
  models may run, so :func:`current_host_app` is the constant ``agimaestro`` and ``AGI_MAESTRO_HOST_APP`` is not read.
* **Dispatch backend** — the CLI that actually runs a model (``agy`` today; ``vibe`` later).
* Model references are backend-qualified (``agy:gemini-4-hydrogen-high``). A bare slug is read
  as an ``agy`` model for backward compatibility.
* Hard policy is keyed by ``backend`` only (ADR 0011 §4): the client that calls the program never changes
  which models may run. A backend without an entry is denied (fail closed), so adding a backend is an
  explicit, reviewable code change. No model is denied by name: efficiency is measured, not written as a rule.
* The active routing table is the user-approved (ACTIVE) table in SQLite, read through
  :func:`get_active_routing_table`. There is no built-in table (ADR 0011 §8): without an approved table the
  program refuses to route instead of dispatching to a list written by hand.
* Each tier holds a ranked list of candidates (ADR 0011 §6): :meth:`RoutingTable.model_for` is the first one, so
  existing callers keep working, and :meth:`RoutingTable.candidates_for` is the whole list for the dispatcher.
* :func:`discover_dispatch_backends` is the extension point for "which model CLIs can this
  machine run" (agy now; vibe and others later).
"""

from __future__ import annotations

import json
import os
import re
import shutil
import sqlite3
from contextlib import closing
from dataclasses import dataclass, field
from enum import Enum
from pathlib import Path
from types import MappingProxyType
from typing import Any, Callable, Iterable, Mapping
from agi_maestro import paths
from agi_maestro.backends.base import UNKNOWN_FAMILY
from agi_maestro.eligibility import ANY_KNOWN_FAMILY, HARD_POLICY as BACKEND_FAMILIES

# --- hosts & backends -------------------------------------------------------------------------

# The installation's own routing table. ADR 0011 §4: the client that calls the program (Antigravity, Claude Code,
# a terminal) does not change which models may run, so there is no host any more; the retired per-client names are
# kept only so old rows and old call sites can still be named.
HOST_AGIMAESTRO = "agimaestro"
HOST_ANTIGRAVITY = "antigravity"
HOST_CLAUDE_CODE = "claude_code"
HOST_CLAUDE_DESKTOP = "claude_desktop"
HOST_CODEX = "codex"

BACKEND_AGY = "agy"
BACKEND_VIBE = "vibe"
BACKEND_CODEX = "codex"
BACKEND_OLLAMA = "ollama"
BACKEND_CLAUDE = "claude"
KNOWN_BACKENDS = (BACKEND_AGY, BACKEND_VIBE, BACKEND_CODEX, BACKEND_OLLAMA, BACKEND_CLAUDE)
DEFAULT_BACKEND = BACKEND_AGY


def current_host_app() -> str:
    """The installation's routing table (``agimaestro``).

    A constant: ``AGI_MAESTRO_HOST_APP`` is no longer read (ADR 0011 §4), so the client the program is called from
    can neither widen nor narrow which models may run.
    """
    return HOST_AGIMAESTRO


def normalize_backends(backends: Iterable[str] | str | None) -> tuple[str, ...] | None:
    """The backend filter a model run takes: the names given, lower-cased, deduplicated and sorted, or ``None``.

    ``None`` and an empty selection both mean "no filter" (every backend). A name that is not one of
    :data:`KNOWN_BACKENDS` is a ``ValueError`` — the command line turns it into a usage error before any quota is
    spent, and a caller that names no known backend can never silently measure everything. A plain string is read as
    one name, so ``normalize_backends("vibe")`` is the same as ``normalize_backends(["vibe"])``.
    """
    if backends is None:
        return None
    given: Iterable[str] = [backends] if isinstance(backends, str) else backends
    names: set[str] = set()
    for raw in given:
        name = str(raw or "").strip().lower()
        if not name:
            continue
        if name not in KNOWN_BACKENDS:
            raise ValueError(f"Unknown backend '{raw}': use one of {', '.join(KNOWN_BACKENDS)}.")
        names.add(name)
    return tuple(sorted(names)) or None


# --- model identifiers ------------------------------------------------------------------------

_EFFORTS = ("low", "medium", "high", "xhigh", "max", "ultra")
_EFFORT_SUFFIX_RE = re.compile(r"-(" + "|".join(_EFFORTS) + r")$")
_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9._\-]{1,95}$")
_DISPLAY_RE = re.compile(r"^(?P<base>[A-Za-z0-9][A-Za-z0-9 ._\-]{0,80}?)\s*\((?P<effort>" + "|".join(_EFFORTS) + r")\)$", re.IGNORECASE)

_FAMILY_PREFIXES: tuple[tuple[str, str], ...] = (
    ("gemini-", "gemini"),
    ("claude-", "claude"),
    ("gpt-", "gpt"),
    ("deepseek-", "deepseek"),
    ("glm-", "glm"),
    ("mistral-", "mistral"),
    ("devstral-", "mistral"),
)


class ModelRefError(ValueError):
    """Raised for malformed model references."""


def split_model_ref(model_ref: str | None) -> tuple[str, str]:
    """Return ``(backend, slug)`` for ``"agy:gemini-x"`` or a bare ``"gemini-x"`` (backend agy)."""
    raw = (model_ref or "").strip().lower()
    if not raw:
        raise ModelRefError("Empty model reference.")
    backend, sep, slug = raw.partition(":")
    if not sep:
        backend, slug = DEFAULT_BACKEND, raw
    if backend not in KNOWN_BACKENDS:
        raise ModelRefError(f"Unknown dispatch backend '{backend}'.")
    if not _SLUG_RE.match(slug):
        raise ModelRefError(f"Malformed model slug '{slug}'.")
    return backend, slug


def qualify_model(model_ref: str) -> str:
    backend, slug = split_model_ref(model_ref)
    return f"{backend}:{slug}"


def model_slug(model_ref: str) -> str:
    """Bare slug suitable for the backend CLI's ``--model`` flag."""
    return split_model_ref(model_ref)[1]


def model_effort(model_ref: str) -> str | None:
    m = _EFFORT_SUFFIX_RE.search(model_slug(model_ref))
    return m.group(1) if m else None


def model_line(model_ref: str) -> str:
    """Model line without the effort suffix (``gemini-4-hydrogen-high`` -> ``gemini-4-hydrogen``).

    Different efforts of one line are the same underlying model and never count as
    independent verifiers.
    """
    return _EFFORT_SUFFIX_RE.sub("", model_slug(model_ref))


def model_family(model_ref: str) -> str:
    slug = model_slug(model_ref)
    for prefix, family in _FAMILY_PREFIXES:
        if slug.startswith(prefix):
            return family
    return "unknown"


def same_model_line(a: str | None, b: str | None) -> bool:
    """True if ``a`` and ``b`` are the same model line.

    Conservative: if either side cannot be normalised (empty, display string that does not parse,
    malformed ref) the answer is True, so callers checking *independence* fail closed.
    """
    slug_a = canonical_model_slug(a)
    slug_b = canonical_model_slug(b)
    if not slug_a or not slug_b:
        return True
    return model_line(slug_a) == model_line(slug_b)


def canonical_model_slug(name: str | None) -> str | None:
    """Normalise a slug (``gemini-4-hydrogen-high``), qualified ref or display name
    (``Gemini 4 Hydrogen (High)``) to a bare slug. Returns ``None`` when it cannot be done
    deterministically."""
    text = (name or "").strip()
    if not text:
        return None
    try:
        return model_slug(text)
    except ModelRefError:
        pass
    m = _DISPLAY_RE.match(text)
    if not m:
        return None
    base = re.sub(r"\s+", "-", m.group("base").strip().lower())
    candidate = f"{base}-{m.group('effort').lower()}"
    return candidate if _SLUG_RE.match(candidate) else None


def _name_tokens(text: str) -> list[str]:
    """The lower-case alphanumeric tokens of a model name: ``Claude Sonnet 5.5`` -> ``claude sonnet 5 5``."""
    return [token for token in re.split(r"[^a-z0-9]+", (text or "").lower()) if token]


def _ordered_subsequence(needle: list[str], haystack: list[str]) -> bool:
    """True when every token of ``needle`` appears in ``haystack`` in the same order (not necessarily adjacent)."""
    if not needle:
        return False
    remaining = iter(haystack)
    return all(token in remaining for token in needle)


def _known_line_of(backend_raw: str, known: "frozenset[str]") -> str | None:
    """The longest known line the internal id belongs to (token boundary), or ``None``."""
    return max(
        (candidate for candidate in known
         if backend_raw == candidate or backend_raw.startswith(candidate + "-")),
        key=len,
        default=None,
    )


def _numeric_version_tokens(backend_raw: str, line: str) -> bool:
    """True when the internal id is the line's tokens plus only purely numeric extra tokens.

    ``gemini-4-helium`` is ``gemini``, ``helium`` plus the version token ``4``, so agy's ``gemini-4-helium`` /
    ``Gemini Helium (Medium)`` record is the catalogue's ``gemini-helium`` line. A non-numeric extra token is another
    line, never this one: ``gemini-helium-lite`` adds ``lite`` and ``gemini-4-neon`` does not carry ``helium`` at all.
    """
    id_tokens = _name_tokens(backend_raw)
    line_tokens = _name_tokens(line)
    if not line_tokens or len(id_tokens) <= len(line_tokens):
        return False
    remaining = iter(id_tokens)
    extra: list[str] = []
    for token in line_tokens:
        for candidate in remaining:
            if candidate == token:
                break
            extra.append(candidate)
        else:
            return False
    extra.extend(remaining)
    return bool(extra) and all(token.isdigit() for token in extra)


def _resolve_from_backend_id(
    backend_raw: str, display_raw: str, known: "frozenset[str]",
) -> str | None:
    """The effort-qualified slug of a record whose display name drifted away from the catalogue.

    The line comes from the internal id: the longest known line the id belongs to (so a sibling such as
    ``<line>-lite`` that is itself a known line wins, exactly like the first rule's sibling check). The effort is
    the id's own suffix when it has one, else the display name's parenthesized effort; two different efforts are an
    inconsistent record. The display name's base must be an ordered subsequence of the line's tokens, so
    ``Gemini Hydrogen`` fits ``gemini-4-hydrogen`` and ``Claude Sonnet 5.5`` fits ``claude-sonnet-5-5``, while
    ``Gemini Neon`` does not fit ``gemini-4-hydrogen``. Without the catalogue there is nothing to take the line
    from, so the record is not attested (fail closed).
    """
    if not known:
        return None
    line = _known_line_of(backend_raw, known)
    if line is None:
        return None
    display = _DISPLAY_RE.match(display_raw)
    display_base = display.group("base").strip() if display else display_raw
    display_effort = display.group("effort").lower() if display else None
    backend_effort = _EFFORT_SUFFIX_RE.search(backend_raw)
    backend_effort = backend_effort.group(1) if backend_effort else None
    if backend_effort and display_effort and backend_effort != display_effort:
        return None
    effort = backend_effort or display_effort
    if effort is None:
        return None
    if not _ordered_subsequence(_name_tokens(display_base), _name_tokens(line)):
        return None
    return f"{line}-{effort}"


def resolve_observed_model(
    backend_model_id: str | None,
    display_model_name: str | None,
    known_model_lines: "frozenset[str] | set[str] | None" = None,
) -> str | None:
    """Resolve the effort-qualified slug a backend actually ran.

    ``agy`` records an un-suffixed internal id (``gemini-4-hydrogen``, ``gemini-4-hydrogen-trial``,
    ``gemini-3.8-flash-n``) and an effort-qualified display name (``Gemini 4 Hydrogen (Medium)``).

    The first rule takes the line from the display name: the internal id must start with that slug's model line,
    otherwise the record is inconsistent and nothing is attested. It fails closed (``None``) when either field is
    missing, when the display name does not carry an effort, or when the internal id is not on the display name's
    model line or names a different effort. With ``known_model_lines`` (from the persisted backend catalogue) the
    internal id must not belong to a longer sibling line (e.g. ``<line>-lite``).

    The second rule covers display-name drift (agy dropped the ``4`` from its Gemini display names, and its Claude
    display names spell ``5.5`` where the id spells ``5-5``): when the first rule rejects the record and the display
    name no longer names a known line, the line comes from the internal id instead
    (:func:`_resolve_from_backend_id`). It needs the catalogue and stays ``None`` without it, so the gate never
    guesses a line. A display name that still names a known line is not drifted: the first rule's rejection stands,
    so a record whose display name and internal id name two known lines is never attested.

    The third rule covers an internal id that only adds a version number to the display name's line: agy runs
    ``gemini-helium-medium`` and records ``gemini-4-helium`` / ``Gemini Helium (Medium)``, where the catalogue line is
    ``gemini-helium``. The display name names the line and its effort, and the id's tokens are that line's tokens plus
    only purely numeric extra tokens (:func:`_numeric_version_tokens`). A non-numeric extra token
    (``gemini-helium-lite``, ``gemini-4-neon``) is another line, and an id that is itself a known line is ambiguous,
    so neither is attested.
    """
    backend_raw = (backend_model_id or "").strip().lower()
    display_raw = (display_model_name or "").strip()
    if not backend_raw or not display_raw:
        return None
    known = frozenset(line.strip().lower() for line in (known_model_lines or ()) if line and line.strip())
    display_slug = canonical_model_slug(display_raw)
    display_effort = model_effort(display_slug) if display_slug else None
    if display_slug and display_effort is not None:
        line = model_line(display_slug)
        # Token boundary: "gemini-4-hydrogen" matches "gemini-4-hydrogen" and "gemini-4-hydrogen-trial" but not
        # "gemini-4-hydrogenx".
        if backend_raw == line or backend_raw.startswith(line + "-"):
            # Sibling-line disambiguation against the catalogue: an internal id that matches a longer known
            # line (e.g. "gemini-4-hydrogen-lite") belongs to that line, not to the display name's line.
            sibling = any(
                len(other) > len(line) and other.startswith(line + "-")
                and (backend_raw == other or backend_raw.startswith(other + "-"))
                for other in known
            )
            backend_effort = _EFFORT_SUFFIX_RE.search(backend_raw)
            if not sibling and (not backend_effort or backend_effort.group(1) == display_effort):
                return display_slug
        elif (line in known and _known_line_of(backend_raw, known) is None
              and _numeric_version_tokens(backend_raw, line)):
            # The id only adds a version number to the display name's line ("gemini-4-helium" for "gemini-helium").
            backend_effort = _EFFORT_SUFFIX_RE.search(backend_raw)
            if not backend_effort or backend_effort.group(1) == display_effort:
                return display_slug
    # The display name still names a known line, so it has not drifted: the first rule's rejection is the answer.
    if display_slug and model_line(display_slug) in known:
        return None
    return _resolve_from_backend_id(backend_raw, display_raw, known)


# --- hard policy --------------------------------------------------------------------------------

@dataclass(frozen=True)
class BackendPolicy:
    """Rules for one backend that no routing table or approval can override (ADR 0011 §4).

    The policy is keyed by backend only: the client that calls the program never changes which models may run.
    ``host`` is kept for compatibility with older callers and is never used in a decision or a message.
    """

    backend: str
    allowed_families: frozenset[str]
    host: str = ""
    denied_line_patterns: tuple[str, ...] = ()
    notes: str = ""

    def allows(self, family: str | None) -> bool:
        """Whether ``family`` may run on this backend.

        An unknown family is never allowed, and neither is the wildcard ``"*"``: it is a policy token, not a family
        a backend can report (fail closed).
        """
        fam = (family or "").strip().lower()
        if not fam or fam in (UNKNOWN_FAMILY, ANY_KNOWN_FAMILY):
            return False
        return ANY_KNOWN_FAMILY in self.allowed_families or fam in self.allowed_families

    def violation(self, model_ref: str, family: str | None = None) -> str | None:
        backend, slug = split_model_ref(model_ref)
        if backend != self.backend:
            return f"Model '{model_ref}' is not a {self.backend} model."
        # An explicit empty family is an unknown family (fail closed), never a reason to guess from the slug.
        fam = (model_family(slug) if family is None else str(family)).strip().lower() or UNKNOWN_FAMILY
        if not self.allows(fam):
            return (
                f"Model family '{fam}' is not allowed on backend '{self.backend}' "
                f"(allowed: {sorted(self.allowed_families)})."
            )
        line = model_line(slug)
        for pattern in self.denied_line_patterns:
            if re.search(pattern, slug) or re.search(pattern, line):
                return f"Model '{slug}' is denied by policy rule '{pattern}'."
        return None


def _policy(backend: str, *, notes: str = "") -> BackendPolicy:
    """One backend's hard policy; the allowed families come from ``eligibility.HARD_POLICY`` (one source)."""
    return BackendPolicy(
        backend=backend,
        allowed_families=frozenset(BACKEND_FAMILIES.get(backend, frozenset())),
        notes=notes,
    )


# Keyed by backend only. A backend absent from this map is denied. No model is denied by name: Flash and agy's
# Claude models were efficiency judgements, and measurement decides (owner decision 2026-11-27, ADR 0011 §4).
HARD_POLICIES: Mapping[str, BackendPolicy] = MappingProxyType({
    BACKEND_AGY: _policy(
        BACKEND_AGY,
        notes="Owner decision 2026-11-27: every family the backend offers is measured; nothing is denied by name.",
    ),
    BACKEND_VIBE: _policy(BACKEND_VIBE),
    BACKEND_CODEX: _policy(BACKEND_CODEX),
    BACKEND_OLLAMA: _policy(BACKEND_OLLAMA),
    BACKEND_CLAUDE: _policy(BACKEND_CLAUDE),
})


def backend_policy(host_app: str | None, backend: str) -> BackendPolicy | None:
    """The hard policy of ``backend``. ``host_app`` is kept for compatibility and never changes the answer."""
    return HARD_POLICIES.get((backend or "").strip().lower())


def hard_policy_violation(model_ref: str | None, host_app: str | None = None, *, family: str | None = None) -> str | None:
    """Reason the model may never be dispatched, or ``None`` if allowed.

    Keyed by backend only (ADR 0011 §4): ``host_app`` is kept for compatibility and never changes the answer.
    ``family`` is the family the backend resolved (discovery); without it the slug prefix is guessed. An unknown
    family is always a violation (fail closed), and an explicit empty ``family`` is an unknown family rather than a
    missing one.
    """
    try:
        backend, _ = split_model_ref(model_ref)
    except ModelRefError as exc:
        return str(exc)
    policy = backend_policy(host_app, backend)
    if policy is None:
        return f"No dispatch policy for backend '{backend}' (fail closed)."
    return policy.violation(model_ref or "", family=family)


# --- routing tiers & table ----------------------------------------------------------------------

class RoutingTier(str, Enum):
    """Abstract capability tiers that ``model_policy.route_model`` assigns to tasks."""

    ENTRY = "ENTRY"                # lightweight, well-specified tasks
    STANDARD = "STANDARD"          # default for audits, exploration, routine verification
    CRITICAL = "CRITICAL"          # evidence-gated critical verification / decisions
    CATASTROPHIC = "CATASTROPHIC"  # evidence-gated catastrophic security / data-loss cases


class RoutingTableError(ValueError):
    """Raised when a routing table violates hard policy or independence invariants."""


# ``model_family``'s answer when the slug prefix says nothing about the family.
_UNKNOWN_FAMILY = "unknown"


def tier_refs(value: "str | Iterable[str]") -> tuple[str, ...]:
    """The refs of one tier, from either stored form: ``"agy:x"`` (v1) or ``["agy:x", "vibe:y"]`` (v2).

    A mapping is malformed: iterating it would silently read its keys as refs, so it is rejected instead.
    """
    if isinstance(value, str):
        return (value,)
    if isinstance(value, Mapping):
        raise TypeError("A tier's candidates must be a list of refs, not a mapping.")
    return tuple(str(ref) for ref in value)


class Candidates(tuple):
    """The ranked candidate refs of one tier (ADR 0011 §6).

    A tuple of qualified refs that also reads as its first ref, so code that still treats a tier as a single model
    (``model_slug(table.assignments[tier])``) keeps working until the dispatcher walks the list.
    """

    def __new__(cls, refs: "Iterable[str]") -> "Candidates":
        return super().__new__(cls, tuple(refs))

    def __str__(self) -> str:
        return self[0] if self else ""

    def strip(self, *chars: str) -> str:
        return str(self).strip(*chars)

    def lower(self) -> str:
        return str(self).lower()


@dataclass(frozen=True)
class RoutingTable:
    """Tier -> ranked candidate refs. The first candidate is the tier's model; the rest are fallbacks (5c)."""

    host: str
    version: str
    source: str  # APPROVED (the active table) | PROPOSED | SUPERSEDED | REJECTED | WITHDRAWN
    assignments: Mapping[RoutingTier, "tuple[str, ...]"] = field(default_factory=dict)
    approved_by: str | None = None
    approved_at: str | None = None
    # Ref -> family the builder recorded (the discovery snapshot knows better than the slug prefix). Empty when the
    # table was built without families; the slug-prefix guess then applies.
    families: Mapping[str, str] = field(default_factory=dict)
    # The engine that built the table, as its stored evidence records it ("v2", ...); "" when the table
    # carries no evidence (a hand-built table). A v2 table may hold one candidate per tier, so the stored
    # form alone does not tell which engine built it.
    engine: str = ""

    def __post_init__(self) -> None:
        # One shape everywhere: a Candidates tuple per tier, whatever the caller passed (a single ref, a list, a
        # tuple). Frozen, so the mapping is replaced rather than mutated.
        object.__setattr__(self, "assignments", MappingProxyType(
            {tier: Candidates(tier_refs(refs)) for tier, refs in self.assignments.items()}))
        object.__setattr__(self, "families", MappingProxyType(_known_families(self.families)))

    def model_for(self, tier: RoutingTier) -> str:
        """The tier's first candidate: the model the current pipeline dispatches to."""
        return self.assignments[tier][0]

    def candidates_for(self, tier: RoutingTier) -> tuple[str, ...]:
        """Every candidate of the tier, best first."""
        return tuple(self.assignments[tier])

    def family_of(self, model_ref: str) -> str:
        """The family the table recorded for the ref, else the slug-prefix guess."""
        q = qualify_model(model_ref)
        return self.families[q] if q in self.families else model_family(q)

    def approved_models(self) -> frozenset[str]:
        return frozenset(qualify_model(ref) for refs in self.assignments.values() for ref in refs)

    def tier_of(self, model_ref: str) -> RoutingTier | None:
        q = qualify_model(model_ref)
        for tier, refs in self.assignments.items():
            if any(qualify_model(ref) == q for ref in refs):
                return tier
        return None

    def to_dict(self) -> dict[str, object]:
        return {
            "host": self.host,
            "version": self.version,
            "source": self.source,
            "approved_by": self.approved_by,
            "approved_at": self.approved_at,
            "assignments": {t.value: [qualify_model(ref) for ref in refs]
                            for t, refs in self.assignments.items()},
            # The same lists with the family of each candidate (the family the builder recorded, else the
            # slug-prefix guess; the discovery snapshot knows better and the CLI view overrides it).
            "candidates": {t.value: [{"ref": qualify_model(ref), "family": self.family_of(ref)} for ref in refs]
                           for t, refs in self.assignments.items()},
        }


def normalise_family(family: Any) -> str:
    """A family name, or ``_UNKNOWN_FAMILY``.

    ``None``, an empty or non-string value, ``"unknown"`` and the policy wildcard ``"*"`` are all unknown: an unknown
    family never counts as another family, so the cross-family rule fails closed.
    """
    if not isinstance(family, str):
        return _UNKNOWN_FAMILY
    fam = family.strip().lower()
    if not fam or fam in (_UNKNOWN_FAMILY, ANY_KNOWN_FAMILY):
        return _UNKNOWN_FAMILY
    return fam


def _known_families(families: Mapping[str, str] | None) -> dict[str, str]:
    """Qualified ref -> normalised family, skipping refs that do not parse."""
    known: dict[str, str] = {}
    for ref, family in (families or {}).items():
        try:
            known[qualify_model(str(ref))] = normalise_family(family)
        except ModelRefError:
            continue
    return known


def _family_of(families: Mapping[str, str] | None) -> "Callable[[str], str]":
    """Ref -> family: the builder's ``families`` mapping when it has the ref, else the slug-prefix guess.

    An explicit unknown family stays unknown (it never falls back to the slug prefix), so a builder that reports
    "unknown" fails the cross-family rule closed.
    """
    known = _known_families(families)

    def family_of(ref: str) -> str:
        try:
            q = qualify_model(ref)
        except ModelRefError:
            return _UNKNOWN_FAMILY
        return known[q] if q in known else model_family(q)

    return family_of


def _other_family(a: str, b: str, family_of: "Callable[[str], str]") -> bool:
    """True only when both families are known and differ: an unknown family (or the wildcard) is never another one."""
    fa, fb = family_of(a), family_of(b)
    unknown = (_UNKNOWN_FAMILY, ANY_KNOWN_FAMILY)
    return fa not in unknown and fb not in unknown and fa != fb


def evidence_families(evidence: "str | Mapping[str, Any] | None") -> dict[str, str]:
    """Ref -> family recorded by the engine that built a table (empty when it recorded none).

    ``evidence`` is a stored ``evidence_json`` string or the evidence mapping itself. Entries that are not a mapping
    are skipped. A candidate entry that carries a ``family`` key records that family even when the value is ``None``,
    empty or not a string: it is then the unknown family, so validation fails closed instead of guessing from the
    slug. A candidate entry without the key records nothing (v1 evidence), and the slug-prefix guess applies.
    """
    if isinstance(evidence, str):
        try:
            evidence = json.loads(evidence or "{}")
        except ValueError:
            return {}
    if not isinstance(evidence, Mapping):
        return {}
    candidates = evidence.get("candidates")
    if not isinstance(candidates, Mapping):
        return {}
    out: dict[str, str] = {}
    for ref, fact in candidates.items():
        if not isinstance(fact, Mapping):
            continue
        if "family" in fact:
            out[str(ref)] = normalise_family(fact["family"])
    return out


def evidence_engine(evidence: "str | Mapping[str, Any] | None") -> str:
    """The engine that built a table, as its stored evidence records it (``""`` when it recorded none).

    ``evidence`` is a stored ``evidence_json`` string or the evidence mapping itself. A missing, malformed or
    non-string ``engine`` records nothing: the caller then falls back to the shape of the table.
    """
    if isinstance(evidence, str):
        try:
            evidence = json.loads(evidence or "{}")
        except ValueError:
            return ""
    if not isinstance(evidence, Mapping):
        return ""
    engine = evidence.get("engine")
    return engine.strip().lower() if isinstance(engine, str) else ""


def table_family(table: RoutingTable, model_ref: str | None) -> str | None:
    """The family ``table`` recorded for ``model_ref``, or None when it recorded none (the slug guess then applies)."""
    try:
        return table.families.get(qualify_model(model_ref or ""))
    except ModelRefError:
        return None


def validate_routing_table(table: RoutingTable, families: Mapping[str, str] | None = None) -> None:
    """ADR 0011 §6: every tier holds at least one candidate, every ref parses and passes the hard policy, no ref is
    repeated inside a tier, and the critical tiers can verify every STANDARD candidate.

    * for every STANDARD candidate ``s``, CRITICAL and CATASTROPHIC each hold a candidate on another model line than
      ``s`` (``same_model_line`` fails closed);
    * when the table holds candidates of two or more families, CRITICAL and CATASTROPHIC each hold, for every
      STANDARD candidate ``s``, one candidate that is both on another model line than ``s`` and of another family
      than ``s``: two verifiers that each satisfy only one half do not make the verification independent.

    ``families`` (ref -> family) comes from the builder; without it the table's own ``families`` are used, and only a
    table that recorded none falls back to the slug-prefix guess. An unknown family counts as the same family, so the
    family rule fails closed. When the families have the ref, the family is also what the hard policy sees: an
    explicit "unknown" or disallowed family fails closed instead of being guessed from the slug, and a Vibe alias with
    a known family passes.
    """
    missing = [t.value for t in RoutingTier if t not in table.assignments]
    if missing:
        raise RoutingTableError(f"Routing table {table.version} misses tiers: {missing}")
    known = _known_families(table.families if families is None else families)
    family_of = _family_of(known)
    for tier in RoutingTier:
        refs = table.candidates_for(tier)
        if not refs:
            raise RoutingTableError(f"Routing table {table.version} tier {tier.value} has no candidate.")
        qualified: list[str] = []
        for ref in refs:
            try:
                qualified.append(qualify_model(ref))
            except ModelRefError as exc:
                raise RoutingTableError(f"Routing table {table.version} tier {tier.value}: {exc}") from exc
            reason = hard_policy_violation(ref, table.host, family=known.get(qualified[-1]))
            if reason:
                raise RoutingTableError(f"Routing table {table.version} tier {tier.value}: {reason}")
        # Duplicates are compared on the qualified refs: "agy:x" and "x" (or another casing) are the same model.
        repeated = sorted({ref for ref in qualified if qualified.count(ref) > 1})
        if repeated:
            raise RoutingTableError(
                f"Routing table {table.version} tier {tier.value} repeats candidate(s): {repeated}")
    standard = table.candidates_for(RoutingTier.STANDARD)
    two_families = len({family_of(ref) for tier in RoutingTier for ref in table.candidates_for(tier)}) > 1
    for tier in (RoutingTier.CRITICAL, RoutingTier.CATASTROPHIC):
        verifiers = table.candidates_for(tier)
        for primary in standard:
            if not any(not same_model_line(verifier, primary) for verifier in verifiers):
                raise RoutingTableError(
                    f"Routing table {table.version}: {tier.value} must offer a candidate on a different model line "
                    f"than STANDARD candidate {primary} to allow independent critical verification."
                )
            if two_families and not any(
                    not same_model_line(verifier, primary) and _other_family(verifier, primary, family_of)
                    for verifier in verifiers):
                raise RoutingTableError(
                    f"Routing table {table.version}: {tier.value} must offer a candidate of another family than "
                    f"STANDARD candidate {primary} (families: {sorted({family_of(r) for r in verifiers})})."
                )


# --- routing-table store (user-approved tables persisted in SQLite, migration 010) -------------------

# The one message a caller sees when the installation has no measured table (ADR 0011 §8). The program never
# falls back to a table written by hand, so the message names the command that builds one.
NO_MEASURED_TABLE_MESSAGE = "No measured routing table: run `agimaestro models setup`."

_configured_store: Path | None = None


def configure_routing_store(db_path: Path | str | None) -> None:
    """Pin the SQLite database that holds approved routing tables for this process (CLI / MCP main)."""
    global _configured_store
    _configured_store = Path(db_path).resolve() if db_path else None


def routing_store_path() -> Path:
    """The pinned store, else the same default database as the CLI and the MCP server (paths.database_path)."""
    if _configured_store is not None:
        return _configured_store
    return paths.database_path()


def _row_value(row: "sqlite3.Row | dict[str, object]", key: str) -> Any:
    """A column of a row, or None when the row does not carry it (tests and older callers pass partial rows)."""
    try:
        return row[key]
    except (KeyError, IndexError):
        return None


def table_from_row(row: "sqlite3.Row | dict[str, object]") -> RoutingTable:
    """Build a RoutingTable from a routing_table_versions row; malformed rows raise RoutingTableError.

    ``assignments_json`` is read in both forms: the v1 ``{"ENTRY": "agy:x"}`` and the v2
    ``{"ENTRY": ["agy:x", "vibe:y"]}``. Writing always uses the v2 form. The families the builder recorded in
    ``evidence_json`` travel with the table, so validation and routing see them again, and so does the engine that
    built it (``RoutingTable.engine``).
    """
    try:
        raw = json.loads(str(row["assignments_json"]))
        if not isinstance(raw, dict):
            raise ValueError("assignments_json must be a JSON object")
        assignments = {RoutingTier[str(k)]: Candidates(qualify_model(ref) for ref in tier_refs(v))
                       for k, v in raw.items()}
    except (KeyError, ValueError, TypeError, AttributeError, ModelRefError) as exc:
        raise RoutingTableError(f"Stored routing table {row['version_id']} is malformed: {exc}") from exc
    return RoutingTable(
        host=str(row["host"]),
        version=str(row["version_id"]),
        source="APPROVED" if row["status"] == "ACTIVE" else str(row["status"]),
        assignments=MappingProxyType(assignments),
        approved_by=row["decided_by"] if row["status"] == "ACTIVE" else None,
        approved_at=row["decided_at"] if row["status"] == "ACTIVE" else None,
        families=MappingProxyType(evidence_families(_row_value(row, "evidence_json"))),
        engine=evidence_engine(_row_value(row, "evidence_json")),
    )


def load_approved_table(host: str, db_path: Path | None = None) -> RoutingTable | None:
    """The ACTIVE user-approved table for ``host``, or None if the store has none (or does not exist yet).

    Read errors other than "table missing" fail closed (RoutingTableError) rather than silently using
    another table.
    """
    path = Path(db_path) if db_path else routing_store_path()
    if not path.is_file():
        return None
    try:
        with closing(sqlite3.connect(f"file:{path.resolve().as_posix()}?mode=ro", uri=True, timeout=30)) as conn:
            conn.row_factory = sqlite3.Row
            conn.execute("PRAGMA query_only=ON")
            row = conn.execute(
                "SELECT * FROM routing_table_versions WHERE host=? AND status='ACTIVE' ORDER BY rowid DESC LIMIT 1",
                (host,),
            ).fetchone()
    except sqlite3.OperationalError as exc:
        if "no such table" in str(exc).lower():
            return None
        raise RoutingTableError(f"Routing-table store unreadable: {exc}") from exc
    except sqlite3.DatabaseError as exc:  # corrupt / not a database: fail closed, never fall back
        raise RoutingTableError(f"Routing-table store unreadable: {exc}") from exc
    return table_from_row(row) if row else None


def load_active_routing_table(host_app: str | None = None, db_path: Path | None = None) -> RoutingTable | None:
    """The ACTIVE table, validated, or None when the store holds none.

    An approved table that no longer validates (e.g. hard policy changed) raises — it is never replaced by another
    table. An approved v2 table is validated with the families its evidence recorded, so a Vibe alias with a known
    family passes and an explicit unknown family fails closed.
    """
    host = host_app or current_host_app()
    table = load_approved_table(host, db_path)
    if table is None:
        return None
    validate_routing_table(table, table.families)
    return table


def get_active_routing_table(host_app: str | None = None, db_path: Path | None = None) -> RoutingTable:
    """Active, validated routing table for ``host_app``; there is no built-in fallback (ADR 0011 §8).

    Raises ``RoutingTableError`` when the installation has no ACTIVE table (the message names
    ``agimaestro models setup``) or when the ACTIVE table no longer validates.
    """
    table = load_active_routing_table(host_app, db_path)
    if table is None:
        raise RoutingTableError(NO_MEASURED_TABLE_MESSAGE)
    return table


def _table_policy_allows(table: RoutingTable, qualified_ref: str, host: str) -> bool:
    """Whether hard policy allows ``qualified_ref`` with the family ``table`` recorded for it (else the slug guess)."""
    return hard_policy_violation(qualified_ref, host, family=table_family(table, qualified_ref)) is None


def is_approved_model(model_ref: str | None, host_app: str | None = None, db_path: Path | None = None) -> bool:
    """Dispatchable = assigned in the active routing table AND allowed by hard policy.

    The family the table recorded for the model is what the policy sees, so an approved Vibe alias with a known
    family is dispatchable and an explicit unknown family fails closed instead of being guessed from the slug.
    """
    try:
        q = qualify_model(model_ref or "")
    except ModelRefError:
        return False
    try:
        table = get_active_routing_table(host_app, db_path)
    except RoutingTableError:
        return False
    return q in table.approved_models() and _table_policy_allows(table, q, table.host)


def was_ever_approved_model(model_ref: str | None, host_app: str | None = None, db_path: Path | None = None) -> bool:
    """Allowed by hard policy AND assigned in the active table or any previously ACTIVE (now SUPERSEDED) approved
    table. Used to judge work that already ran (e.g. cross-model independence of an in-flight audit) so approving a
    new table does not retroactively invalidate it.

    Only tables that were really ACTIVE count: there is no built-in table any more (ADR 0011 §8). Every candidate
    table is judged with the family it recorded for the model, so a historical row that recorded an explicit unknown
    or disallowed family fails closed instead of passing on the slug-prefix guess."""
    host = host_app or current_host_app()
    try:
        q = qualify_model(model_ref or "")
    except ModelRefError:
        return False
    if is_approved_model(model_ref, host, db_path):
        return True
    path = Path(db_path) if db_path else routing_store_path()
    if not path.is_file():
        return False
    try:
        with closing(sqlite3.connect(f"file:{path.resolve().as_posix()}?mode=ro", uri=True, timeout=30)) as conn:
            conn.row_factory = sqlite3.Row
            rows = conn.execute(
                "SELECT * FROM routing_table_versions WHERE host=? AND status IN ('ACTIVE','SUPERSEDED') AND decided_at IS NOT NULL",
                (host,),
            ).fetchall()
    except sqlite3.DatabaseError:
        return False
    for row in rows:
        try:
            table = table_from_row({**dict(row), "status": "ACTIVE"})
        except RoutingTableError:
            continue
        if q in table.approved_models() and _table_policy_allows(table, q, host):
            return True
    return False


def approved_model_slugs(host_app: str | None = None, db_path: Path | None = None) -> list[str]:
    return sorted(model_slug(m) for m in get_active_routing_table(host_app, db_path).approved_models())


# --- backend discovery (extension point) ----------------------------------------------------------

@dataclass(frozen=True)
class DispatchBackendInfo:
    backend: str
    executable: str | None
    available: bool
    detail: str


def agy_executable() -> Path | None:
    """Locate agy (ANTIGRAVITY_CLI_EXE, %LOCALAPPDATA%\agy\bin\agy.exe, PATH)."""
    return _agy_executable()


def _agy_executable() -> Path | None:
    override = os.environ.get("ANTIGRAVITY_CLI_EXE")
    candidates = [Path(override)] if override else []
    local = os.environ.get("LOCALAPPDATA")
    if local:
        candidates.append(Path(local) / "agy" / "bin" / "agy.exe")
    which = shutil.which("agy")
    if which:
        candidates.append(Path(which))
    for cand in candidates:
        if cand.is_file():
            return cand
    return None


def discover_dispatch_backends() -> list[DispatchBackendInfo]:
    """Model CLIs this machine can dispatch to. Only ``agy`` is implemented; other backends are
    reported as not implemented so callers can see the extension point without using them."""
    agy = _agy_executable()
    infos = [
        DispatchBackendInfo(
            backend=BACKEND_AGY,
            executable=str(agy) if agy else None,
            available=agy is not None,
            detail="Antigravity CLI" if agy else "agy executable not found",
        )
    ]
    infos.append(DispatchBackendInfo(
        backend=BACKEND_VIBE, executable=None, available=False,
        detail="NOT_IMPLEMENTED: vibe dispatch is planned for a later phase.",
    ))
    return infos
