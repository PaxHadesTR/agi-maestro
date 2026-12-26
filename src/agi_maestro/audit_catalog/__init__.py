"""The audit check catalog and the audit profiles (ADR 0014 §2 and §5).

A **check** is the unit of the catalog: an id, a category (a label), the focus text an auditor model gets, where the
check's findings come from (an agent, the program, or a named tool), the evidence classes it may produce, whether it
supports diff scope, the wave that implements it and its cost tier. Checks are data, not code paths.

A check's ``kind`` is ``check`` (the default) or ``enrichment``. An enrichment produces no findings of its own, so it
carries no evidence classes and cannot be added to a ``--checks`` spec: it only marks work the program does for the
audit's benefit (``INFRA-RUNTIME`` collects runtime signatures).

A **profile** is a named selection: a scope, a discovery tier, the evidence classes it may produce, a time target, the
checks the program runs itself, the checks a tool runs, and the passes that group the agent checks. ``standard``
reproduces the three lenses the primary audit used to hard-code, so the audit's coverage does not change when the
passes come from here. The built-in profiles are package data; a user adds ``[profiles.<name>]`` to ``config.toml``,
optionally with ``extends``, and the same validation applies to both.

:func:`evidence_class_for` is the one rule that turns a check and a source into the evidence class of a finding
(ADR 0014 §3): the program decides it, a model never chooses it.

Everything is validated on load and fails closed: a duplicate id, an unknown category, source, evidence class, wave,
discovery tier or scope, a pass check an agent cannot run, a tool check without a tool, a program check without the
program, or a profile that names a check the catalog does not have raises :class:`CatalogError` instead of silently
shrinking the audit.
"""

from __future__ import annotations

import hashlib
import json
from collections.abc import Mapping
from importlib import resources
from typing import Any

CATEGORIES: tuple[str, ...] = (
    "security",
    "bugs",
    "architecture",
    "performance",
    "tests",
    "infrastructure",
    "ui",
)
EVIDENCE_CLASSES: tuple[str, ...] = ("E1", "E2", "E3", "E4")
CHECK_KIND = "check"
ENRICHMENT_KIND = "enrichment"
CHECK_KINDS: tuple[str, ...] = (CHECK_KIND, ENRICHMENT_KIND)
WAVES: tuple[int, ...] = (1, 2, 3)
COSTS: tuple[str, ...] = ("low", "medium", "high")
SCOPES: tuple[str, ...] = ("full", "diff")
# How deep a profile asks the primary audit's discovery passes to look (ADR 0014 §5). ``default`` is today's routing.
DISCOVERY_TIERS: tuple[str, ...] = ("entry", "default", "frontier")
DEFAULT_DISCOVERY_TIER = "default"
PROGRAM_SOURCE = "program"
AGENT_SOURCE = "agent"
TOOL_SOURCE = "tool"
TOOL_SOURCE_PREFIX = "tool:"
DEFAULT_PROFILE = "standard"
# The check id of a finding recorded before the catalog existed (ADR 0014 §7).
LEGACY_CHECK_ID = "LEGACY"

_PACKAGE = "agi_maestro.audit_catalog"
_CHECKS_FILE = "checks.json"
_PROFILES_DIR = "profiles"
_CACHE: dict[str, Any] = {}


class CatalogError(RuntimeError):
    """The catalog or a profile is malformed, or a profile names something the catalog does not have."""


class ChecksSpecError(CatalogError):
    """A ``--checks`` spec names something the catalog does not have, or adds a check an agent cannot run."""


def _read_json(relative: str) -> Any:
    try:
        text = resources.files(_PACKAGE).joinpath(relative).read_text(encoding="utf-8")
    except (FileNotFoundError, ModuleNotFoundError) as exc:
        raise CatalogError(f"The audit catalog file {relative!r} is missing from {_PACKAGE}.") from exc
    try:
        return json.loads(text)
    except ValueError as exc:
        raise CatalogError(f"The audit catalog file {relative!r} is not valid JSON: {exc}") from exc


def _profile_files() -> list[str]:
    try:
        entries = resources.files(_PACKAGE).joinpath(_PROFILES_DIR).iterdir()
    except (FileNotFoundError, ModuleNotFoundError) as exc:
        raise CatalogError(f"The audit catalog has no {_PROFILES_DIR}/ directory.") from exc
    return sorted(f"{_PROFILES_DIR}/{entry.name}" for entry in entries if entry.name.endswith(".json"))


def _load_config() -> dict[str, Any]:
    """The user's ``config.toml``, read the way the program reads its other settings (``paths.load_config``)."""
    from agi_maestro import paths

    try:
        return paths.load_config()
    except paths.ConfigError as exc:
        raise CatalogError(f"The configuration file cannot be read, so its profiles cannot be used: {exc}") from exc


def _validate_check(check: Any, index: int) -> dict[str, Any]:
    where = f"checks[{index}]"
    if not isinstance(check, dict):
        raise CatalogError(f"{where} must be a JSON object.")
    for field in ("id", "category", "title", "focus", "sources", "evidence", "diff_scope", "wave", "cost"):
        if field not in check:
            raise CatalogError(f"{where} is missing the field {field!r}.")
    check_id = str(check["id"] or "").strip()
    if not check_id:
        raise CatalogError(f"{where} has an empty id.")
    if str(check["category"]) not in CATEGORIES:
        raise CatalogError(
            f"Check {check_id} has the unknown category {check['category']!r}; known: {list(CATEGORIES)}."
        )
    for field in ("title", "focus"):
        if not str(check[field] or "").strip():
            raise CatalogError(f"Check {check_id} has an empty {field}.")
    sources = check["sources"]
    if not isinstance(sources, list) or not sources:
        raise CatalogError(f"Check {check_id} must list at least one source.")
    for source in sources:
        text = str(source or "")
        if text in (AGENT_SOURCE, PROGRAM_SOURCE):
            continue
        if text.startswith(TOOL_SOURCE_PREFIX) and text[len(TOOL_SOURCE_PREFIX):].strip():
            continue
        raise CatalogError(
            f"Check {check_id} has the unknown source {source!r}; use 'agent', 'program' or 'tool:<name>'."
        )
    kind = str(check.get("kind") or CHECK_KIND)
    if kind not in CHECK_KINDS:
        raise CatalogError(
            f"Check {check_id} has the unknown kind {check.get('kind')!r}; known: {list(CHECK_KINDS)}."
        )
    evidence = check["evidence"]
    if not isinstance(evidence, list) or (kind != ENRICHMENT_KIND and not evidence):
        raise CatalogError(f"Check {check_id} must list at least one evidence class.")
    for evidence_class in evidence:
        if str(evidence_class) not in EVIDENCE_CLASSES:
            raise CatalogError(
                f"Check {check_id} has the unknown evidence class {evidence_class!r}; known: {list(EVIDENCE_CLASSES)}."
            )
    if not isinstance(check["diff_scope"], bool):
        raise CatalogError(f"Check {check_id} has a non-boolean diff_scope.")
    if isinstance(check["wave"], bool) or check["wave"] not in WAVES:
        raise CatalogError(f"Check {check_id} has the unknown wave {check['wave']!r}; known: {list(WAVES)}.")
    if str(check["cost"]) not in COSTS:
        raise CatalogError(f"Check {check_id} has the unknown cost {check['cost']!r}; known: {list(COSTS)}.")
    return check


def _has_source(check: dict[str, Any], source: str) -> bool:
    return source in [str(one) for one in check.get("sources") or []]


def _has_tool_source(check: dict[str, Any]) -> bool:
    return any(str(one).startswith(TOOL_SOURCE_PREFIX) for one in check.get("sources") or [])


def is_enrichment(check: str | Mapping[str, Any]) -> bool:
    """Whether a catalog entry is an enrichment (adds context/evidence, produces no findings of its own)."""
    entry = check_by_id(check) if isinstance(check, str) else check
    return str(entry.get("kind") or CHECK_KIND) == ENRICHMENT_KIND


def _validate_profile(profile: Any, where: str, checks: Mapping[str, dict[str, Any]]) -> dict[str, Any]:
    """One profile, built-in or from ``config.toml``, validated against the catalog (ADR 0014 §5).

    A profile never relaxes a gate: it only chooses which checks run and how deep discovery looks. The three source
    rules keep that honest - a pass is a model's work, ``tool_checks`` is a tool's, ``program_checks`` is the
    program's - so a profile cannot ask a model to run a check that has no agent source, or claim a tool check the
    catalog does not back with a tool.
    """
    if not isinstance(profile, dict):
        raise CatalogError(f"The profile {where} must be a JSON object.")
    for field in ("name", "purpose", "scope", "discovery_tier", "evidence", "time_target_minutes",
                  "program_checks", "tool_checks", "passes"):
        if field not in profile:
            raise CatalogError(f"The profile {where} is missing the field {field!r}.")
    name = str(profile["name"] or "").strip()
    if not name:
        raise CatalogError(f"The profile {where} has an empty name.")
    if not str(profile["purpose"] or "").strip():
        raise CatalogError(f"Profile {name} has an empty purpose; the terminal picker shows it.")
    if str(profile["scope"]) not in SCOPES:
        raise CatalogError(f"Profile {name} has the unknown scope {profile['scope']!r}; known: {list(SCOPES)}.")
    if str(profile["discovery_tier"]) not in DISCOVERY_TIERS:
        raise CatalogError(
            f"Profile {name} has the unknown discovery_tier {profile['discovery_tier']!r}; "
            f"known: {list(DISCOVERY_TIERS)}."
        )
    evidence = profile["evidence"]
    if not isinstance(evidence, list) or not evidence:
        raise CatalogError(f"Profile {name} must list at least one evidence class.")
    for evidence_class in evidence:
        if str(evidence_class) not in EVIDENCE_CLASSES:
            raise CatalogError(
                f"Profile {name} has the unknown evidence class {evidence_class!r}; "
                f"known: {list(EVIDENCE_CLASSES)}."
            )
    minutes = profile["time_target_minutes"]
    if isinstance(minutes, bool) or not isinstance(minutes, int) or minutes <= 0:
        raise CatalogError(f"Profile {name} must give time_target_minutes as a positive integer, not {minutes!r}.")
    program_checks = profile["program_checks"]
    if not isinstance(program_checks, list):
        raise CatalogError(f"Profile {name} must list its program_checks as an array.")
    tool_checks = profile["tool_checks"]
    if not isinstance(tool_checks, list):
        raise CatalogError(f"Profile {name} must list its tool_checks as an array.")
    passes = profile["passes"]
    if not isinstance(passes, list) or not passes:
        raise CatalogError(f"Profile {name} must have at least one pass.")
    seen_keys: set[str] = set()
    for index, one_pass in enumerate(passes):
        pass_where = f"profile {name} passes[{index}]"
        if not isinstance(one_pass, dict):
            raise CatalogError(f"{pass_where} must be a JSON object.")
        for field in ("key", "title", "checks"):
            if field not in one_pass:
                raise CatalogError(f"{pass_where} is missing the field {field!r}.")
        key = str(one_pass["key"] or "").strip()
        if not key:
            raise CatalogError(f"{pass_where} has an empty key.")
        if key in seen_keys:
            raise CatalogError(f"Profile {name} has two passes with the key {key!r}.")
        seen_keys.add(key)
        if not str(one_pass["title"] or "").strip():
            raise CatalogError(f"{pass_where} has an empty title.")
        if not isinstance(one_pass["checks"], list) or not one_pass["checks"]:
            raise CatalogError(f"{pass_where} must list at least one check.")
    for check_id in [*program_checks, *(c for p in passes for c in p["checks"]), *tool_checks]:
        if str(check_id) not in checks:
            raise CatalogError(f"Profile {name} refers to the unknown check {check_id!r}.")
        if is_enrichment(checks[str(check_id)]):
            raise CatalogError(
                f"Profile {name} lists {check_id!r}, which is an enrichment and produces no findings of its own."
            )
    for check_id in (c for p in passes for c in p["checks"]):
        if not _has_source(checks[str(check_id)], AGENT_SOURCE):
            raise CatalogError(
                f"Profile {name} puts the check {check_id!r} in a pass, but the catalog gives it no agent source; "
                "a pass is a model's work."
            )
    for check_id in tool_checks:
        if not _has_tool_source(checks[str(check_id)]):
            raise CatalogError(
                f"Profile {name} lists the check {check_id!r} in tool_checks, but the catalog gives it no tool source."
            )
    for check_id in program_checks:
        if not _has_source(checks[str(check_id)], PROGRAM_SOURCE):
            raise CatalogError(
                f"Profile {name} lists the check {check_id!r} in program_checks, but the catalog gives it no "
                "program source."
            )
    return profile


def _load_all() -> dict[str, Any]:
    """The validated catalog and every built-in profile, read once and cached."""
    cached = _CACHE.get("all")
    if cached is not None:
        return cached
    raw = _read_json(_CHECKS_FILE)
    if not isinstance(raw, dict) or "checks" not in raw:
        raise CatalogError(f"{_CHECKS_FILE} must be an object with a 'checks' array.")
    if int(raw.get("version") or 0) != 1:
        raise CatalogError(f"{_CHECKS_FILE} has the unsupported version {raw.get('version')!r}; this program reads 1.")
    checks = [_validate_check(check, index) for index, check in enumerate(raw["checks"])]
    check_ids: set[str] = set()
    for check in checks:
        if check["id"] in check_ids:
            raise CatalogError(f"The catalog has two checks with the id {check['id']!r}.")
        check_ids.add(check["id"])
    by_id = {str(check["id"]): check for check in checks}
    profiles: dict[str, dict[str, Any]] = {}
    for relative in _profile_files():
        profile = _validate_profile(_read_json(relative), relative, by_id)
        if profile["name"] in profiles:
            raise CatalogError(f"Two profiles are named {profile['name']!r}.")
        profiles[profile["name"]] = profile
    if DEFAULT_PROFILE not in profiles:
        raise CatalogError(f"The catalog has no {DEFAULT_PROFILE!r} profile.")
    loaded = {"version": int(raw["version"]), "checks": checks, "by_id": by_id, "profiles": profiles}
    _CACHE["all"] = loaded
    return loaded


def clear_cache() -> None:
    """Drop the cached catalog and profiles (a test that changes the data on disk or in memory calls this)."""
    _CACHE.clear()


def load_catalog() -> dict[str, Any]:
    """The validated catalog: ``{"version": 1, "checks": [...]}``. Read-only; the caller must not mutate it."""
    loaded = _load_all()
    return {"version": loaded["version"], "checks": loaded["checks"]}


def _user_profile_tables(config: Mapping[str, Any] | None = None) -> Mapping[str, Any]:
    """The ``[profiles.<name>]`` tables of a configuration, or an empty mapping when there are none.

    ``config`` is the loaded ``config.toml``; without it the program's own file is read.
    """
    loaded = _load_config() if config is None else config
    if not isinstance(loaded, Mapping) or "profiles" not in loaded:
        return {}
    tables = loaded["profiles"]
    if not isinstance(tables, Mapping):
        raise CatalogError("config.toml: 'profiles' must be a table of [profiles.<name>] tables.")
    return tables


def _resolve_user_profile(
    name: str,
    tables: Mapping[str, Any],
    builtins: Mapping[str, dict[str, Any]],
    resolved: dict[str, dict[str, Any]],
    checks: Mapping[str, dict[str, Any]],
    chain: tuple[str, ...],
) -> dict[str, Any]:
    """One ``[profiles.<name>]`` table with its ``extends`` chain applied and the result validated."""
    if name in resolved:
        return resolved[name]
    if name in chain:
        raise CatalogError(f"The user profile {name!r} extends itself: {' -> '.join((*chain, name))}.")
    entry = tables[name]
    if not isinstance(entry, Mapping):
        raise CatalogError(f"The user profile {name!r} must be a table ([profiles.{name}]).")
    declared = str(entry.get("name") or "").strip()
    if declared and declared != name:
        raise CatalogError(
            f"The user profile {name!r} declares the name {declared!r}; the table key is a profile's name."
        )
    base_name = str(entry.get("extends") or "").strip()
    base: dict[str, Any] = {}
    if base_name:
        if base_name in builtins:
            base = builtins[base_name]
        elif base_name in tables:
            base = _resolve_user_profile(base_name, tables, builtins, resolved, checks, (*chain, name))
        else:
            raise CatalogError(f"The user profile {name!r} extends the unknown profile {base_name!r}.")
    merged: dict[str, Any] = dict(base)
    for field, value in entry.items():
        if field in ("extends", "name"):
            continue
        # A list replaces the base's list: a `passes` list replaces all passes (ADR 0014 §5).
        merged[str(field)] = value
    merged["name"] = name
    profile = _validate_profile(merged, f"[profiles.{name}]", checks)
    resolved[name] = profile
    return profile


def validate_user_profiles(config: Mapping[str, Any] | None = None) -> dict[str, dict[str, Any]]:
    """The user's profiles of a parsed configuration, validated, with ``extends`` applied (ADR 0014 §5).

    ``config`` is the loaded ``config.toml``; without it the program's own file is read. A user profile may not
    reuse a built-in name: the built-in profiles are the program's own data, and a name that meant two things
    would make a run's record ambiguous.
    """
    tables = _user_profile_tables(config)
    if not tables:
        return {}
    loaded = _load_all()
    builtins = loaded["profiles"]
    for name in tables:
        if str(name) in builtins:
            raise CatalogError(
                f"The user profile {str(name)!r} reuses a built-in profile's name; choose another name."
            )
    resolved: dict[str, dict[str, Any]] = {}
    for name in tables:
        _resolve_user_profile(str(name), tables, builtins, resolved, loaded["by_id"], ())
    return resolved


def user_profiles() -> dict[str, dict[str, Any]]:
    """The user's profiles from ``config.toml``, validated, with ``extends`` applied (ADR 0014 §5)."""
    return validate_user_profiles()


def profile_names() -> list[str]:
    """Every profile a run may choose: the built-in ones, then the user's, each sorted."""
    return sorted([*_load_all()["profiles"], *user_profiles()])


def load_profile(name: str = DEFAULT_PROFILE) -> dict[str, Any]:
    """One profile as it is written: a built-in ``profiles/<name>.json``, else a ``[profiles.<name>]`` table."""
    profiles = _load_all()["profiles"]
    # Validated first, every time: a [profiles.<built-in>] table must fail closed even when the built-in is asked for,
    # never be ignored in silence.
    user = user_profiles()
    profile = profiles.get(str(name))
    if profile is not None:
        return profile
    profile = user.get(str(name))
    if profile is None:
        raise CatalogError(f"Unknown audit profile {name!r}; known: {sorted([*profiles, *user])}.")
    return profile


def check_by_id(check_id: str) -> dict[str, Any]:
    """One check of the catalog."""
    for check in _load_all()["checks"]:
        if check["id"] == str(check_id):
            return check
    raise CatalogError(f"Unknown audit check {check_id!r}.")


def evidence_class_for(check_id: str, source: str) -> str:
    """The evidence class a finding of ``check_id`` gets from ``source`` (ADR 0014 §3).

    The program decides this; a model never chooses it. An agent's finding is ``E2`` when the check may produce code
    evidence and ``E4`` when it may only produce an advisory; a check with neither is not an agent's to run, so it
    raises instead of quietly producing a finding the verification contract cannot handle. The program's own checks
    take the first class of their list, a tool's hits are ``E1``, and a finding without a catalog check (``LEGACY``)
    is ``E2``, as every finding was before the catalog.
    """
    source = str(source or "")
    if source not in (AGENT_SOURCE, PROGRAM_SOURCE, TOOL_SOURCE) and not source.startswith(TOOL_SOURCE_PREFIX):
        raise CatalogError(f"Unknown finding source {source!r}; use 'agent', 'program' or 'tool'.")
    if str(check_id) == LEGACY_CHECK_ID:
        return "E2"
    check = check_by_id(check_id)
    if is_enrichment(check):
        raise CatalogError(f"Check {check_id} is an enrichment and produces no findings of its own.")
    evidence = [str(one) for one in check["evidence"]]
    if source == AGENT_SOURCE:
        if "E2" in evidence:
            return "E2"
        if "E4" in evidence:
            return "E4"
        raise CatalogError(
            f"Check {check_id} produces no code-evidenced or advisory finding (evidence: {evidence}); "
            "an agent must not run it."
        )
    if source == PROGRAM_SOURCE:
        return evidence[0]
    return "E1"


def _profile_hash(resolved: dict[str, Any]) -> str:
    """The sha256 of the canonical JSON of a resolved profile, its check entries included."""
    payload = {key: value for key, value in resolved.items() if key != "profile_hash"}
    canonical = json.dumps(payload, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def canonical_profile_json(resolved: dict[str, Any]) -> str:
    """A resolved profile as canonical JSON, the form a run stores in ``audit_runs.profile_json``."""
    return json.dumps(resolved, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def with_profile_hash(resolved: dict[str, Any]) -> dict[str, Any]:
    """A resolved profile with its hash recomputed, for a caller that changed it after resolution.

    The rubrics are the one such caller (ADR 0014 §6): their texts live in the profile's check entries, so the hash
    must cover them, exactly as it covers a one-off ``--checks`` change.
    """
    result = dict(resolved)
    result["profile_hash"] = _profile_hash(result)
    return result


def parse_checks_spec(spec: str) -> list[tuple[str, str]]:
    """``"+PERF-HOTPATH,-UI-STATES"`` as ``[("+", "PERF-HOTPATH"), ("-", "UI-STATES")]`` (ADR 0014 §5).

    Every id must be a catalog check id, and ``+ID`` must be a check an agent can run or the program runs itself: a
    one-off change may add a model's work or the program's own check (``+TEST-CI``, ``+PERF-BENCH``, ADR 0017 §4) or
    remove a check, never invent one and never hand a tool-only check to a model.
    """
    text = str(spec or "").strip()
    if not text:
        raise ChecksSpecError("The checks spec is empty; use a comma list of +ID and -ID.")
    operations: list[tuple[str, str]] = []
    for raw in text.split(","):
        item = raw.strip()
        if not item:
            raise ChecksSpecError(f"The checks spec {spec!r} has an empty entry; use a comma list of +ID and -ID.")
        sign, check_id = item[0], item[1:].strip()
        if sign not in ("+", "-"):
            raise ChecksSpecError(f"The checks spec entry {item!r} must start with '+' or '-'.")
        if not check_id:
            raise ChecksSpecError(f"The checks spec entry {item!r} names no check id.")
        try:
            check = check_by_id(check_id)
        except CatalogError as exc:
            # The spec's own error type, so a caller can tell a bad spec from a broken catalog.
            raise ChecksSpecError(str(exc)) from None
        if sign == "+" and is_enrichment(check):
            raise ChecksSpecError(
                f"The checks spec adds {check_id!r}, which is an enrichment and produces no findings of its own."
            )
        if sign == "+" and not (_has_source(check, AGENT_SOURCE) or _has_source(check, PROGRAM_SOURCE)):
            raise ChecksSpecError(
                f"The checks spec adds {check_id!r}, but the catalog gives it no agent source and no program "
                "source; a model cannot run it and the program does not run it."
            )
        operations.append((sign, check_id))
    return operations


def apply_checks_spec(resolved: dict[str, Any], spec: str) -> dict[str, Any]:
    """A resolved profile with a one-off ``--checks`` spec applied, and the hash of the result (ADR 0014 §5).

    ``+ID`` adds a check the program runs itself to ``program_checks``, and a check an agent can run to the pass whose
    checks share its category, else to the last pass; a check with both sources is added to both (ADR 0017 §4).
    ``-ID`` removes it from every pass and from both check lists, and drops a pass left empty. The hash is recomputed,
    so a one-off change shows in the run's record.
    """
    operations = parse_checks_spec(spec)
    passes = [
        {"key": str(one_pass["key"]), "title": str(one_pass["title"]), "checks": list(one_pass["checks"])}
        for one_pass in resolved.get("passes") or []
    ]
    program_checks = [str(c) for c in resolved.get("program_checks") or []]
    tool_checks = [str(c) for c in resolved.get("tool_checks") or []]
    for sign, check_id in operations:
        if sign == "-":
            for one_pass in passes:
                one_pass["checks"] = [c for c in one_pass["checks"] if str(c["id"]) != check_id]
            passes = [one_pass for one_pass in passes if one_pass["checks"]]
            program_checks = [c for c in program_checks if c != check_id]
            tool_checks = [c for c in tool_checks if c != check_id]
            continue
        check = check_by_id(check_id)
        if _has_source(check, PROGRAM_SOURCE) and check_id not in program_checks:
            program_checks.append(check_id)
        if not _has_source(check, AGENT_SOURCE):
            continue  # the program's own check: it has no pass to join
        if any(str(c["id"]) == check_id for one_pass in passes for c in one_pass["checks"]):
            continue  # the profile already runs it
        target = next(
            (one_pass for one_pass in passes
             if any(str(c["category"]) == str(check["category"]) for c in one_pass["checks"])),
            None,
        )
        if target is None:
            if not passes:
                raise ChecksSpecError(
                    f"The checks spec leaves no pass, so {check_id!r} has nowhere to go."
                )
            target = passes[-1]
        target["checks"].append(check)
    if not passes:
        raise ChecksSpecError("The checks spec removes every check of every pass; a profile needs at least one pass.")
    result = dict(resolved)
    result["passes"] = passes
    result["program_checks"] = program_checks
    result["tool_checks"] = tool_checks
    result["profile_hash"] = _profile_hash(result)
    return result


def resolve_profile(name: str = DEFAULT_PROFILE, *, checks: str | None = None) -> dict[str, Any]:
    """A profile with its passes' check entries and the hash of the result.

    The hash pins what a run actually audited: it changes when a check's focus, category, sources, evidence classes,
    wave or cost changes, and when the profile's passes, scope, discovery tier, evidence classes, time target or tool
    checks change. A ``checks`` spec is applied before the hash is taken, so a one-off change shows in it too.
    """
    profile = load_profile(name)
    passes = [
        {
            "key": str(one_pass["key"]),
            "title": str(one_pass["title"]),
            "checks": [check_by_id(check_id) for check_id in one_pass["checks"]],
        }
        for one_pass in profile["passes"]
    ]
    resolved: dict[str, Any] = {
        "name": str(profile["name"]),
        "scope": str(profile["scope"]),
        "discovery_tier": str(profile["discovery_tier"]),
        "evidence": [str(one) for one in profile["evidence"]],
        "time_target_minutes": int(profile["time_target_minutes"]),
        "program_checks": [str(check_id) for check_id in profile["program_checks"]],
        "tool_checks": [str(check_id) for check_id in profile["tool_checks"]],
        "passes": passes,
    }
    resolved["profile_hash"] = _profile_hash(resolved)
    if checks is not None:
        # An explicit spec is validated even when blank: an empty --checks is an error, never "no change".
        resolved = apply_checks_spec(resolved, checks)
    return resolved


def default_profile_name(config: Mapping[str, Any] | None = None) -> str:
    """``[audit] default_profile`` from ``config.toml``, else ``standard`` (ADR 0014 §5).

    ``config`` is the loaded file; without it the program's own file is read. The Settings screen passes the file it
    already loaded, so the value it shows and the value a run uses come from the same reader (ADR 0018 §2).
    """
    config = _load_config() if config is None else config
    if not isinstance(config, Mapping) or "audit" not in config:
        return DEFAULT_PROFILE
    audit = config["audit"]
    if not isinstance(audit, Mapping):
        raise CatalogError("config.toml: 'audit' must be a table ([audit]).")
    if "default_profile" not in audit:
        return DEFAULT_PROFILE
    value = audit["default_profile"]
    if not isinstance(value, str) or not value.strip():
        raise CatalogError("config.toml: [audit] default_profile must be a profile name.")
    return value.strip()


DEFAULT_MAX_ADVISORIES = 10


def max_advisories(config: Mapping[str, Any] | None = None) -> int:
    """``[audit] max_advisories`` from ``config.toml``, else 10 (ADR 0014 §3).

    The noise cap of one run: at most this many advisories are kept, ranked by verified severity and then confidence.
    Read here, next to ``[audit] default_profile``, so every ``[audit]`` setting has one reader. A value that is not a
    non-negative integer fails closed instead of silently keeping the default. ``config`` is the loaded file; without
    it the program's own file is read.
    """
    config = _load_config() if config is None else config
    if not isinstance(config, Mapping) or "audit" not in config:
        return DEFAULT_MAX_ADVISORIES
    audit = config["audit"]
    if not isinstance(audit, Mapping):
        raise CatalogError("config.toml: 'audit' must be a table ([audit]).")
    if "max_advisories" not in audit:
        return DEFAULT_MAX_ADVISORIES
    value = audit["max_advisories"]
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        raise CatalogError("config.toml: [audit] max_advisories must be a non-negative integer.")
    return value


def chosen_profile_name(explicit: str | None = None, project_default: str | None = None) -> str:
    """The profile a run uses (ADR 0014 §5).

    The order is the explicit choice, then the project's setting, then ``[audit] default_profile``, then ``standard``.
    The scheduled weekly audit uses the same order without an explicit choice.
    """
    if explicit is not None:
        text = str(explicit).strip()
        if not text:
            raise CatalogError("The chosen audit profile is blank; name a profile.")
        return text
    text = str(project_default or "").strip()
    if text:
        return text
    return default_profile_name()


def profile_choices() -> list[tuple[str, str, int]]:
    """``(name, purpose, time_target_minutes)`` for every profile, for the terminal picker (ADR 0014 §5)."""
    profiles = {**_load_all()["profiles"], **user_profiles()}
    return [
        (name, str(profiles[name].get("purpose") or ""), int(profiles[name]["time_target_minutes"]))
        for name in sorted(profiles)
    ]


def profile_check_ids(resolved: dict[str, Any]) -> list[str]:
    """Every check id a resolved profile runs: its passes' checks, then the program's own checks."""
    out: list[str] = []
    for one_pass in resolved.get("passes") or []:
        for check in one_pass.get("checks") or []:
            if isinstance(check, Mapping) and is_enrichment(check):
                continue
            check_id = str(check.get("id") if isinstance(check, dict) else check)
            if check_id and check_id not in out:
                out.append(check_id)
    for check_id in resolved.get("program_checks") or []:
        cid = str(check_id)
        try:
            if is_enrichment(cid):
                continue
        except CatalogError:
            pass
        if cid not in out:
            out.append(cid)
    return out


def agent_checks(resolved: dict[str, Any]) -> list[dict[str, Any]]:
    """The checks of a resolved profile an auditor model runs, in pass order."""
    out: list[dict[str, Any]] = []
    seen: set[str] = set()
    for one_pass in resolved.get("passes") or []:
        for check in one_pass.get("checks") or []:
            if check["id"] in seen or is_enrichment(check) or AGENT_SOURCE not in check.get("sources", []):
                continue
            seen.add(check["id"])
            out.append(check)
    return out
