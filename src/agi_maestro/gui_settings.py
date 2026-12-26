"""The Settings screen's document: every setting of ``config.toml`` the program reads (ADR 0019 §2.3).

``GET /api/v1/settings`` answers this document. It is built from :data:`SETTINGS_GROUPS` — one module-level tuple, the
only place a setting is added — and never from dumping the whole configuration: a table the tuple does not name is not
in the answer, whatever ``config.toml`` holds.

**The three shapes.** A group is one table of ``config.toml``, and its ``kind`` says how the screen edits it:

- ``keys`` — a plain table of scalar settings (``[engine]``, ``[policy]``, ``[repair]``): ``settings`` is one entry per
  key, each with ``key`` (dotted, ``engine.max_jobs``), ``value`` (the effective value, read by the program's own
  reader for the setting), ``default`` (the built-in default), ``source`` (``default`` when the key is absent from
  ``config.toml``, ``config`` when the file sets it, ``project`` for a setting a project row supplies — none of them is
  project-scoped today), ``type``, ``applies``, ``description`` and the bounds or the choices the code defines.
- ``list`` — an array of tables (``[[rubrics]]``, ``[[benchmarks]]``, ``[[ui_flows]]``): ``items`` is the entries the
  file holds, and ``item_schema`` describes one entry.
- ``map`` — a family of dotted tables (``[profiles.<name>]``, ``[backends.<name>]``, ``[budget.<kind>.<pool>]``,
  ``[quota.reserve.<pool>]``): ``entries`` is the entries the file holds, keyed by their name, and ``entry_schema``
  describes one entry.

**The types.** ``integer``, ``number``, ``boolean``, ``string``, ``choice`` (a string from ``choices``),
``string_list`` (a list of strings, each from ``choices`` when the setting names them), ``path`` and ``url``. A schema
field may also be ``table`` or ``table_list``, for a nested table (a benchmark's ``budget``, a UI flow's ``steps``, a
profile's ``passes``).

**``applies``** says when a change takes effect, decided per setting from where the code reads it: ``next_job`` when
the program reads the setting each time it uses it, ``engine_restart`` when the Engine reads it once at its start
(``engine.max_jobs`` and ``engine.api``, which ``runner.run_engine`` and ``api.start_server`` keep for their whole
life), and ``immediate`` when the running Engine follows the file (``tray.enabled``, within seconds). The GUI's ``config.set`` and ``config.reset`` previews carry a warning for the second kind, so a change that
needs a restart says so instead of looking applied.

**The program's own loader is the validator.** :data:`TABLE_LOADERS` gives, for every table of the document, the
function the program itself runs to read it: ``AdvisorSettings.from_config``, ``backend_settings``,
``benchmark_settings``, ``budget.validate``, ``DiscoverySettings.from_config``, ``api_enabled``,
``UserPolicy.from_config``, ``validate_user_profiles``, ``quota_reserve.validate``, ``RepairSettings.from_config``,
``parse_rubrics`` and ``parse_benchmarks``. ``config_edit`` runs it on the new text before it replaces
``config.toml``, and :func:`validate_setting` runs it on the prospective configuration at the preview, so a value the
program would refuse is ``invalid`` before anything is written. A table the program cannot read at all is a
:class:`SettingsError` naming the table, never a silently defaulted value.

An entry the program refuses without refusing the table — a rubric whose ``id`` is not a valid id, a benchmark whose
``argv`` carries a shell — is reported by ``rubrics show`` and ``bench list``, and :func:`validate_table` refuses it
when the GUI writes the table: the owner never stores an entry the program would drop.

**Never a secret.** No setting of ``config.toml`` is a credential: the webhook's address and format live in
``secrets.toml`` (``paths.secrets_path``), the Engine's token and the MCP clients' tokens in the data directory, and
the GUI password's hash in ``gui-password.json``. None of them is a table of ``config.toml``, so none of them can
appear here.

The learning switch's stored override (``agimaestro learning disable``) is program state, not configuration:
``GET /api/v1/learning/rules`` reports it, and this document reports the ``[learning]`` value the override falls back
to.
"""

from __future__ import annotations

import copy
from dataclasses import dataclass
from typing import Any, Callable, Mapping

from agi_maestro import updates as updates_module
from agi_maestro import (
    advisor_permissions,
    advisor_settings,
    budget,
    discovery,
    eligibility,
    learning,
    limits_settings,
    maintenance,
    notifications,
    paths,
    quota_reserve,
    repair_settings,
    rubrics,
)
from agi_maestro.upkeep import learned as upkeep_learned
from agi_maestro.audit_catalog import (
    DEFAULT_MAX_ADVISORIES,
    DEFAULT_PROFILE,
    DISCOVERY_TIERS,
    EVIDENCE_CLASSES,
    SCOPES,
    default_profile_name,
    max_advisories,
    profile_choices,
    validate_user_profiles,
)
from agi_maestro.backends import settings as backend_settings_module
from agi_maestro.benchmarks import declarations as benchmark_declarations
from agi_maestro.benchmarks import settings as benchmark_settings
from agi_maestro.engine import audit as engine_audit
from agi_maestro.engine import runner
from agi_maestro.runtime_context import ui_check
from agi_maestro.runtime_signals import runtime_settings, watches

# The types a setting can have, and the sources its effective value can come from (ADR 0019 §2.3).
SETTING_TYPES: tuple[str, ...] = (
    "integer",
    "number",
    "boolean",
    "string",
    "choice",
    "string_list",
    "path",
    "url",
)
# A schema field may also be a nested table, which no scalar setting is: a benchmark's `budget`, a UI flow's `steps`,
# a profile's `passes`.
SCHEMA_TYPES: tuple[str, ...] = SETTING_TYPES + ("table", "table_list")
SETTING_SOURCES: tuple[str, ...] = ("default", "config", "project", "learned")
# When a change to a setting takes effect (ADR 0019 §2.3): the next job the Engine runs, the next Engine start, or at
# once. It is decided per setting from where the code reads it, and the Settings screen shows it so a change that needs a
# restart says so instead of looking applied.
APPLIES_NEXT_JOB = "next_job"
APPLIES_ENGINE_RESTART = "engine_restart"
APPLIES_IMMEDIATE = "immediate"
SETTING_APPLIES: tuple[str, ...] = (APPLIES_NEXT_JOB, APPLIES_ENGINE_RESTART, APPLIES_IMMEDIATE)
# The three shapes of a group (ADR 0019 §2.3).
GROUP_KIND_KEYS = "keys"
GROUP_KIND_LIST = "list"
GROUP_KIND_MAP = "map"
GROUP_KINDS: tuple[str, ...] = (GROUP_KIND_KEYS, GROUP_KIND_LIST, GROUP_KIND_MAP)


class SettingsError(ValueError):
    """The configuration cannot be read as the Settings screen needs it: a table or a value is invalid."""


def _no_choices(config: Mapping[str, Any] | None = None) -> tuple[str, ...]:
    """The choices of a setting that offers none."""
    return ()


@dataclass(frozen=True)
class FieldSpec:
    """One field of a ``list`` group's item or a ``map`` group's entry, as the screen's form shows it.

    ``required`` is what the form asks for, not what the loader enforces: a profile that extends another may leave
    every field out, and the loader is the one that decides. ``choices`` answers the values the code allows, read when
    the document is built, so a catalog a user extends is never stale here.
    """

    name: str
    type: str
    required: bool = False
    choices: Callable[[], tuple[str, ...]] = _no_choices
    description: str = ""


@dataclass(frozen=True)
class SettingSpec:
    """One setting the Settings screen offers: where it lives, what it is, and how its effective value is read.

    ``read`` is the program's own reader for the setting, so the screen and the code that uses the setting cannot
    disagree; it takes the loaded configuration and answers the effective value. ``choices`` answers the values the
    code allows, read when the document is built: the audit profiles come from the catalog, which a user may extend,
    and the advisor's permission modes come from the configuration the document is built for. ``check`` is the extra
    rule a value must meet that its type cannot express (a ``backend:model`` ref names a known backend, a workspace
    folder is not the data directory), and it answers the reason it refuses, or ``None``; it is given the data
    directory the caller means, so the API checks the Engine's own home. ``applies`` says when a change takes effect.
    """

    key: str
    section: str
    name: str
    type: str
    default: Any
    read: Callable[[Mapping[str, Any]], Any]
    applies: str
    minimum: int | float | None = None
    maximum: int | float | None = None
    choices: Callable[[Mapping[str, Any]], tuple[str, ...]] = _no_choices
    description: str = ""
    check: Callable[..., str | None] | None = None
    # The value as the file holds it, when the screen edits another shape (``deny_families``: refs → a table).
    to_file: Callable[[Any], Any] | None = None


@dataclass(frozen=True)
class GroupSpec:
    """One table of ``config.toml`` as the Settings screen offers it (ADR 0019 §2.3).

    ``table`` is the family's root: the name ``config.set_table`` takes and the one ``config_edit`` replaces. For a
    ``map`` group the entries live in dotted tables under it (``[profiles.<name>]``, ``[budget.<kind>.<pool>]``), and
    ``entry_path`` turns one entry's name into the key path of its header, so the writer emits the table the user
    writes. ``read_entries`` and ``write_entries`` translate between the document's flat ``entries`` and the file's
    nested tables; a group whose entries are one level deep uses the identity.
    """

    table: str
    label: str
    kind: str
    settings: tuple[SettingSpec, ...] = ()
    item_schema: tuple[FieldSpec, ...] = ()
    entry_schema: tuple[FieldSpec, ...] = ()
    read_entries: Callable[[Mapping[str, Any]], dict[str, Any]] | None = None
    write_entries: Callable[[Mapping[str, Any]], dict[str, Any]] | None = None
    entry_path: Callable[[str], tuple[str, ...]] = lambda name: (name,)
    # The fields the group's document carries beside its settings, for a table whose screen needs more than one
    # value per key (the advisor's permission modes, ADR 0019 §3).
    extra: Callable[[Mapping[str, Any]], dict[str, Any]] | None = None


def _profile_names(config: Mapping[str, Any] | None = None) -> tuple[str, ...]:
    """The audit profiles a project may default to, or an empty tuple when the catalog cannot be read."""
    try:
        return tuple(name for name, _purpose, _minutes in profile_choices())
    except Exception:  # noqa: BLE001 - a broken catalog is the audit's problem, not the settings screen's
        return ()


def _backend_names(config: Mapping[str, Any] | None = None) -> tuple[str, ...]:
    """The backend names a user may write in ``config.toml``, or an empty tuple when the registry cannot be read."""
    try:
        return advisor_settings.known_backend_names()
    except Exception:  # noqa: BLE001 - a broken registry is the discovery's problem, not the settings screen's
        return ()


def _ref_reason(value: Any, *, what: str) -> str | None:
    """Why a ``backend:<name>`` ref is not one, or ``None`` when it is: the backend must be one the program knows."""
    text = str(value or "").strip()
    backend, sep, rest = text.partition(":")
    if not sep or not rest.strip():
        return f"must be a {what} of the form backend:name, not {value!r}"
    known = _backend_names()
    if known and backend.strip().lower() not in known:
        return f"names the unknown backend {backend.strip().lower()!r}; the backends are {', '.join(known)}"
    return None


def _model_ref_reason(value: Any, home: Path | None = None) -> str | None:
    """Why a ``backend:model`` ref is not one. ``home`` is the data directory, which a ref never needs."""
    return _ref_reason(value, what="model ref")


def _family_ref_reason(value: Any, home: Path | None = None) -> str | None:
    """Why a ``backend:family`` ref is not one. ``home`` is the data directory, which a ref never needs."""
    return _ref_reason(value, what="family ref")


def _calls_per_window_reason(value: Any, home: Path | None = None) -> str | None:
    """Why ``[policy] min_calls_per_window`` is not a whole, non-negative count (ADR 0023 §3).

    ``home`` is the data directory, which a count never needs. 0 is valid: it is the default, and it turns the absolute
    small-pool rule off. ``[policy] min_relative_capacity`` is a bounded number, so its type and bounds refuse a value
    the loader would not read.
    """
    if isinstance(value, bool) or not isinstance(value, int) or value < 0:
        return "must be a whole number of calls, 0 or more (0 turns the rule off)"
    return None


def _engine_api(config: Mapping[str, Any]) -> bool:
    """``[engine] api``: the program's own reader, which turns the listener off only for an explicit ``false``."""
    from agi_maestro.engine.api import api_enabled

    return api_enabled(config)


def _mcp_apply(config: Mapping[str, Any]) -> bool:
    """``[mcp] apply``: the program's own reader (``mcp_server.apply_enabled``), with the same default of on."""
    return paths.setting_bool("AGI_MAESTRO_APPLY", ("mcp", "apply"), True, config=config)


def _advisor(config: Mapping[str, Any]) -> advisor_settings.AdvisorSettings:
    """``[advisor]`` as the program reads it."""
    return advisor_settings.AdvisorSettings.from_config(config)


def _advisor_support(settings: advisor_settings.AdvisorSettings) -> Any:
    """The advisor support of the configured backend, or ``None`` when this machine has no such backend.

    A configuration the registry cannot read supports no panel turn, exactly as the panel's own state reads it, so the
    modes the screen offers and the modes the panel runs can never disagree.
    """
    from agi_maestro import advisor

    try:
        return advisor.advisor_support_for(settings.backend)
    except Exception:  # noqa: BLE001 - a backend that cannot be read offers Read alone
        return None


def _permission_mode_choices(config: Mapping[str, Any] | None = None) -> tuple[str, ...]:
    """The permission modes the advisor's backend offers, as its installed CLI lists them (ADR 0019 §3.1).

    Read is always offered; an acting mode only when the CLI's own ``--permission-mode`` choices name a value for it.
    The backend is the one the given configuration names — the document's own, never the file on disk — so the modes
    the screen offers are the modes the configuration it shows would run. A configuration that cannot be read, or a
    machine with no advisor, offers Read alone.
    """
    try:
        settings = advisor_settings.AdvisorSettings.from_config(
            config if config is not None else paths.load_config()
        )
    except (paths.ConfigError, ValueError):
        return (advisor_permissions.MODE_READ,)
    return advisor_permissions.offered_modes(_advisor_support(settings))


def _workspace_reason(folder: Any, home: Path | None = None) -> str | None:
    """Why one folder cannot be in ``[advisor] workspace``, or ``None`` when it can (ADR 0019 §3.2).

    ``home`` is the data directory the caller means: the Engine's own when the API builds the document, so a custom
    home is checked instead of the platform's default.
    """
    return advisor_permissions.workspace_reason(folder, home=home)


# The two keys of `[advisor]` whose write decides whether an acting mode has a workspace (ADR 0019 §3.2). A write that
# names one of them must not leave an acting mode without a usable folder; a write that names neither keeps the file as
# it is, so a configuration already in that state stays editable and the panel guides the owner instead of the Engine
# refusing to start.
ADVISOR_WORKSPACE_KEYS: tuple[str, ...] = ("advisor.permission_mode", "advisor.workspace")


def advisor_workspace_reason(config: Mapping[str, Any], *, home: Path | None = None) -> str | None:
    """Why ``[advisor]`` would leave an acting mode without a usable workspace, or ``None`` when it would not.

    The rule of ADR 0019 §3.2 read as one question about a whole configuration: every mode but Read works only in the
    folders the owner lists, so an acting mode with an empty list, or with a folder the advisor may not work in, is a
    state the owner must never be able to save. ``home`` is the data directory the caller means, exactly as
    :func:`_workspace_reason` takes it. A table the program cannot read answers ``None``: its own loader refuses it,
    with its own message, before this rule is asked.
    """
    try:
        settings = _advisor(config)
    except (ValueError, RuntimeError):
        return None
    if not advisor_permissions.is_acting(settings.mode):
        return None
    folders = settings.workspace_folders
    if not folders:
        return (
            f"the '{settings.mode}' permission mode needs `[advisor] workspace`: name the folders the advisor may "
            "work in, or switch the mode to read (ADR 0019 §3.2)"
        )
    problems = advisor_permissions.workspace_problems(folders, home=home)
    if problems:
        return (
            f"the '{settings.mode}' permission mode needs a usable `[advisor] workspace`: "
            + "; ".join(problems)
            + " (ADR 0019 §3.2)"
        )
    return None


def _check_advisor_workspace(spec: SettingSpec, config: Mapping[str, Any], *, home: Path | None = None) -> None:
    """Refuse a write of the mode or the workspace that would leave an acting mode without a usable folder."""
    if spec.key not in ADVISOR_WORKSPACE_KEYS:
        return
    reason = advisor_workspace_reason(config, home=home)
    if reason is not None:
        raise SettingsError(f"{spec.key}: {reason}.")


def _advisor_permission_document(config: Mapping[str, Any]) -> dict[str, Any]:
    """The advisor's permission modes as the Settings screen shows them (ADR 0019 §3.1-§3.2, ADR 0020 §1-§4).

    ``permission_mode``, ``workspace`` and ``card_expiry`` are the effective values, ``permission_modes_offered`` is
    what the backend's installed CLI lists, ``card_expiry_choices`` is what the setting accepts, and ``warnings`` is
    the catalog key of the text the screen shows next to each acting mode: the server answers the key, and the screen
    says it in the owner's language. ``migrated_from`` is the mode ADR 0020 §1 removed, when the file still names it,
    so the screen can say once that the value was read as Auto.
    """
    settings = _advisor(config)
    offered = advisor_permissions.offered_modes(_advisor_support(settings))
    return {
        "permission": {
            "permission_mode": settings.mode,
            "workspace": list(settings.workspace_folders),
            "permission_modes_offered": list(offered),
            "warnings": dict(advisor_permissions.WARNING_KEYS),
            "card_expiry": settings.card_expiry_value,
            "card_expiry_choices": list(advisor_permissions.CARD_EXPIRY_CHOICES),
            "migrated_from": settings.migrated_from,
        }
    }


def _policy(config: Mapping[str, Any]) -> eligibility.UserPolicy:
    """``[policy]`` as the program reads it."""
    return eligibility.UserPolicy.from_config(config)


def _repair(config: Mapping[str, Any]) -> repair_settings.RepairSettings:
    """``[repair]`` as the program reads it."""
    return repair_settings.RepairSettings.from_config(config)


def _discovery(config: Mapping[str, Any]) -> discovery.DiscoverySettings:
    """``[discovery]`` as the program reads it."""
    return discovery.DiscoverySettings.from_config(config)


def _backend_schema() -> tuple[FieldSpec, ...]:
    """One field per key the backends declare, so the schema cannot drift from what a backend accepts."""
    declared: dict[str, str] = {}
    for _name, keys in backend_settings_module.declared_settings().items():
        for key, (_keyword, kind) in keys.items():
            declared[key] = "integer" if kind is int else "number"
    return tuple(
        FieldSpec(
            name=key,
            type=declared[key],
            description=(
                "A positive whole number of seconds."
                if declared[key] == "integer"
                else "A number that is not negative."
            ),
        )
        for key in sorted(declared)
    )


def _split_once(name: str) -> tuple[str, ...]:
    """``"audit.Gemini Models"`` as ``("audit", "Gemini Models")``: the kind and the pool of a budget entry."""
    kind, _sep, pool = str(name).partition(".")
    return (kind, pool) if pool else (kind,)


def _deny_families_table(refs: Any) -> dict[str, list[str]]:
    """``backend:family`` refs as the ``[policy] deny_families`` table the loader reads."""
    table: dict[str, list[str]] = {}
    for ref in refs or ():
        backend, _, family = str(ref).strip().partition(":")
        families = table.setdefault(backend.strip().lower(), [])
        if family.strip().lower() not in families:
            families.append(family.strip().lower())
    return table


def _deny_families(denied: Mapping[str, Any]) -> list[str]:
    """``[policy] deny_families`` as the ``backend:family`` refs the screen edits."""
    refs: list[str] = []
    for backend, families in denied.items():
        for family in families:
            refs.append(f"{backend}:{family}")
    return sorted(refs)


def _budget_entries(config: Mapping[str, Any]) -> dict[str, Any]:
    """``[budget]`` as one entry per ``<kind>.<pool>``, the name the screen edits."""
    node = config.get("budget") if isinstance(config, Mapping) else None
    entries: dict[str, Any] = {}
    if not isinstance(node, Mapping):
        return entries
    for kind, pools in node.items():
        if not isinstance(pools, Mapping):
            continue
        for pool, limits in pools.items():
            entries[f"{kind}.{pool}"] = dict(limits) if isinstance(limits, Mapping) else limits
    return entries


def _budget_table(entries: Mapping[str, Any]) -> dict[str, Any]:
    """The document's flat ``<kind>.<pool>`` entries as the nested ``[budget.<kind>.<pool>]`` tables."""
    table: dict[str, Any] = {}
    for name, limits in entries.items():
        kind, pool = _split_once(str(name))
        table.setdefault(kind, {})[pool] = dict(limits) if isinstance(limits, Mapping) else limits
    return table


def _quota_entries(config: Mapping[str, Any]) -> dict[str, Any]:
    """``[quota.reserve]`` as one entry per pool."""
    node = config.get("quota") if isinstance(config, Mapping) else None
    reserve = node.get(quota_reserve.TABLE) if isinstance(node, Mapping) else None
    if not isinstance(reserve, Mapping):
        return {}
    return {str(pool): dict(values) if isinstance(values, Mapping) else values for pool, values in reserve.items()}


def _table_entries(table: str) -> Callable[[Mapping[str, Any]], dict[str, Any]]:
    """The reader of a ``map`` group whose entries are the table's own sub-tables (``[profiles.<name>]``)."""

    def read(config: Mapping[str, Any]) -> dict[str, Any]:
        node = config.get(table) if isinstance(config, Mapping) else None
        if not isinstance(node, Mapping):
            return {}
        return {str(name): dict(values) if isinstance(values, Mapping) else values for name, values in node.items()}

    return read


def _identity_table(entries: Mapping[str, Any]) -> dict[str, Any]:
    """The document's entries as the file's table, for a ``map`` group whose entries are one level deep."""
    return {str(name): dict(values) if isinstance(values, Mapping) else values for name, values in entries.items()}


# The document (ADR 0019 §2.3). Adding a setting means adding one entry here and nothing else; a table that is not
# here is not in the answer. Every entry is a setting of `config.toml`: no credential lives in that file.
SETTINGS_GROUPS: tuple[GroupSpec, ...] = (
    GroupSpec(
        table="engine",
        label="Engine",
        kind=GROUP_KIND_KEYS,
        settings=(
            SettingSpec(
                key="engine.max_jobs",
                section="engine",
                name="max_jobs",
                type="integer",
                default=runner.DEFAULT_MAX_JOBS,
                minimum=1,
                maximum=runner.MAX_JOBS_LIMIT,
                read=runner.max_jobs,
                # The Engine reads it once, when it starts (`runner.run_engine` keeps the limit for its whole life).
                applies=APPLIES_ENGINE_RESTART,
                description="How many jobs the Engine runs at once.",
            ),
            SettingSpec(
                key="engine.max_quota_parks",
                section="engine",
                name="max_quota_parks",
                type="integer",
                default=engine_audit.DEFAULT_MAX_QUOTA_PARKS,
                minimum=1,
                maximum=engine_audit.MAX_QUOTA_PARKS_LIMIT,
                read=engine_audit.max_quota_parks,
                applies=APPLIES_NEXT_JOB,
                description="How many times one job may wait for quota to renew before it fails.",
            ),
            SettingSpec(
                key="engine.api",
                section="engine",
                name="api",
                type="boolean",
                default=True,
                read=_engine_api,
                # The listener is created at the Engine's start, so turning it off needs a restart.
                applies=APPLIES_ENGINE_RESTART,
                description="Whether the Engine serves its local HTTP API and the GUI.",
            ),
        ),
    ),
    GroupSpec(
        table="audit",
        label="Audit",
        kind=GROUP_KIND_KEYS,
        settings=(
            SettingSpec(
                key="audit.default_profile",
                section="audit",
                name="default_profile",
                type="choice",
                default=DEFAULT_PROFILE,
                choices=_profile_names,
                read=default_profile_name,
                applies=APPLIES_NEXT_JOB,
                description="The profile an audit uses when the command names none.",
            ),
            SettingSpec(
                key="audit.max_advisories",
                section="audit",
                name="max_advisories",
                type="integer",
                default=DEFAULT_MAX_ADVISORIES,
                minimum=0,
                read=max_advisories,
                applies=APPLIES_NEXT_JOB,
                description="How many advisories one report may carry.",
            ),
        ),
    ),
    GroupSpec(
        table="limits",
        label="Limits",
        kind=GROUP_KIND_KEYS,
        settings=(
            SettingSpec(
                key="limits.audit_pass_seconds",
                section="limits",
                name=limits_settings.AUDIT_PASS,
                type="integer",
                default=limits_settings.default_seconds(limits_settings.AUDIT_PASS),
                minimum=limits_settings.MIN_SECONDS,
                maximum=limits_settings.MAX_SECONDS,
                read=lambda config: limits_settings.limit_seconds(limits_settings.AUDIT_PASS, config),
                # Each pass reads the limit when it is dispatched, so the next job uses it.
                applies=APPLIES_NEXT_JOB,
                description="How long one primary audit pass may run.",
            ),
            SettingSpec(
                key="limits.verification_seconds",
                section="limits",
                name=limits_settings.VERIFICATION,
                type="integer",
                default=limits_settings.default_seconds(limits_settings.VERIFICATION),
                minimum=limits_settings.MIN_SECONDS,
                maximum=limits_settings.MAX_SECONDS,
                read=lambda config: limits_settings.limit_seconds(limits_settings.VERIFICATION, config),
                applies=APPLIES_NEXT_JOB,
                description="How long one verification may run.",
            ),
            SettingSpec(
                key="limits.repair_cycle_seconds",
                section="limits",
                name=limits_settings.REPAIR_CYCLE,
                type="integer",
                default=limits_settings.default_seconds(limits_settings.REPAIR_CYCLE),
                minimum=limits_settings.MIN_SECONDS,
                maximum=limits_settings.MAX_SECONDS,
                read=lambda config: limits_settings.limit_seconds(limits_settings.REPAIR_CYCLE, config),
                applies=APPLIES_NEXT_JOB,
                description="How long one repair attempt may run.",
            ),
        ),
    ),
    GroupSpec(
        table="learning",
        label="Learning",
        kind=GROUP_KIND_KEYS,
        settings=(
            SettingSpec(
                key="learning.auto_suppress",
                section="learning",
                name=learning.AUTO_SUPPRESS_KEY,
                type="boolean",
                default=learning.DEFAULT_AUTO_SUPPRESS,
                read=lambda config: learning.learning_settings(config)[learning.AUTO_SUPPRESS_KEY],
                applies=APPLIES_NEXT_JOB,
                description="Whether a dismissed pattern suppresses the same finding in later runs.",
            ),
        ),
    ),
    GroupSpec(
        table="notifications",
        label="Notifications",
        kind=GROUP_KIND_KEYS,
        settings=(
            SettingSpec(
                key="notifications.desktop",
                section="notifications",
                name="desktop",
                type="boolean",
                default=True,
                read=lambda config: notifications.settings_from_config(config).desktop,
                applies=APPLIES_NEXT_JOB,
                description="Whether the desktop channel delivers.",
            ),
            SettingSpec(
                key="notifications.webhook",
                section="notifications",
                name="webhook",
                type="boolean",
                default=False,
                read=lambda config: notifications.settings_from_config(config).webhook,
                applies=APPLIES_NEXT_JOB,
                description="Whether the webhook channel delivers; its address is not in this file.",
            ),
            SettingSpec(
                key="notifications.min_severity",
                section="notifications",
                name="min_severity",
                type="choice",
                default=notifications.INFO,
                choices=lambda config: notifications.SEVERITIES,
                read=lambda config: notifications.settings_from_config(config).min_severity,
                applies=APPLIES_NEXT_JOB,
                description="The lowest severity a channel delivers.",
            ),
            SettingSpec(
                key="notifications.events",
                section="notifications",
                name="events",
                type="string_list",
                default=list(notifications.DEFAULT_EVENTS),
                choices=lambda config: notifications.EVENTS,
                read=lambda config: list(notifications.settings_from_config(config).events),
                applies=APPLIES_NEXT_JOB,
                description="The events a channel delivers; an empty list delivers none.",
            ),
        ),
    ),
    GroupSpec(
        table="maintenance",
        label="Maintenance",
        kind=GROUP_KIND_KEYS,
        settings=(
            SettingSpec(
                key="maintenance.osv_refresh",
                section="maintenance",
                name="osv_refresh",
                type="boolean",
                default=maintenance.DEFAULT_OSV_REFRESH,
                read=lambda config: maintenance.maintenance_settings(config)["osv_refresh"],
                applies=APPLIES_NEXT_JOB,
                description="Whether the daily pass refreshes the OSV vulnerability database.",
            ),
            SettingSpec(
                key="maintenance.tools_check",
                section="maintenance",
                name="tools_check",
                type="boolean",
                default=maintenance.DEFAULT_TOOLS_CHECK,
                read=lambda config: maintenance.maintenance_settings(config)["tools_check"],
                applies=APPLIES_NEXT_JOB,
                description="Whether the daily pass checks the pinned tool images.",
            ),
        ),
    ),
    GroupSpec(
        table="runtime",
        label="Runtime",
        kind=GROUP_KIND_KEYS,
        settings=(
            SettingSpec(
                key="runtime.keep_samples",
                section="runtime",
                name="keep_samples",
                type="boolean",
                default=False,
                read=lambda config: runtime_settings(config)["keep_samples"],
                applies=APPLIES_NEXT_JOB,
                description="Whether the raw runtime log samples are kept.",
            ),
            SettingSpec(
                key="runtime.gone_after_days",
                section="runtime",
                name="gone_after_days",
                type="integer",
                default=watches.DEFAULT_GONE_AFTER_DAYS,
                minimum=1,
                maximum=watches.MAX_GONE_AFTER_DAYS,
                read=lambda config: runtime_settings(config)["gone_after_days"],
                applies=APPLIES_NEXT_JOB,
                description="Days before a silent runtime signature is marked gone.",
            ),
            SettingSpec(
                key="runtime.watch_max_days",
                section="runtime",
                name="watch_max_days",
                type="integer",
                default=watches.DEFAULT_WATCH_MAX_DAYS,
                minimum=1,
                maximum=watches.MAX_WATCH_MAX_DAYS,
                read=lambda config: runtime_settings(config)["watch_max_days"],
                applies=APPLIES_NEXT_JOB,
                description="The longest after-deploy watch.",
            ),
        ),
    ),
    GroupSpec(
        table="retention",
        label="Retention",
        kind=GROUP_KIND_KEYS,
        settings=(
            SettingSpec(
                key="retention.reports_per_project",
                section="retention",
                name="reports_per_project",
                type="integer",
                default=maintenance.DEFAULT_REPORTS_PER_PROJECT,
                minimum=1,
                read=lambda config: maintenance.retention_settings(config)["reports_per_project"],
                applies=APPLIES_NEXT_JOB,
                description="Reports kept per project.",
            ),
            SettingSpec(
                key="retention.log_days",
                section="retention",
                name="log_days",
                type="integer",
                default=maintenance.DEFAULT_LOG_DAYS,
                minimum=1,
                read=lambda config: maintenance.retention_settings(config)["log_days"],
                applies=APPLIES_NEXT_JOB,
                description="Days a log is kept.",
            ),
            SettingSpec(
                key="retention.record_days",
                section="retention",
                name="record_days",
                type="integer",
                default=maintenance.DEFAULT_RECORD_DAYS,
                minimum=1,
                read=lambda config: maintenance.retention_settings(config)["record_days"],
                applies=APPLIES_NEXT_JOB,
                description="Days a record is kept.",
            ),
            SettingSpec(
                key="retention.backups",
                section="retention",
                name="backups",
                type="integer",
                default=maintenance.DEFAULT_BACKUPS,
                minimum=1,
                read=lambda config: maintenance.retention_settings(config)["backups"],
                applies=APPLIES_NEXT_JOB,
                description="Database backups kept.",
            ),
            SettingSpec(
                key="retention.quarantine_days",
                section="retention",
                name="quarantine_days",
                type="integer",
                default=maintenance.DEFAULT_QUARANTINE_DAYS,
                minimum=1,
                read=lambda config: maintenance.retention_settings(config)["quarantine_days"],
                applies=APPLIES_NEXT_JOB,
                description="Days a quarantined item is kept.",
            ),
            SettingSpec(
                key="retention.test_image_days",
                section="retention",
                name="test_image_days",
                type="integer",
                default=maintenance.DEFAULT_TEST_IMAGE_DAYS,
                minimum=1,
                read=lambda config: maintenance.retention_settings(config)["test_image_days"],
                applies=APPLIES_NEXT_JOB,
                description="Days a test container image is kept.",
            ),
            SettingSpec(
                key="retention.runtime_signature_days",
                section="retention",
                name="runtime_signature_days",
                type="integer",
                default=maintenance.DEFAULT_RUNTIME_SIGNATURE_DAYS,
                minimum=1,
                read=lambda config: maintenance.retention_settings(config)["runtime_signature_days"],
                applies=APPLIES_NEXT_JOB,
                description="Days a runtime signature is kept.",
            ),
            SettingSpec(
                key="retention.screenshot_days",
                section="retention",
                name="screenshot_days",
                type="integer",
                default=maintenance.DEFAULT_SCREENSHOT_DAYS,
                minimum=1,
                read=lambda config: maintenance.retention_settings(config)["screenshot_days"],
                applies=APPLIES_NEXT_JOB,
                description="Days a UI check screenshot is kept.",
            ),
        ),
    ),
    GroupSpec(
        table="ui",
        label="UI checks",
        kind=GROUP_KIND_KEYS,
        settings=(
            SettingSpec(
                key="ui.keep_screenshots",
                section="ui",
                name="keep_screenshots",
                type="boolean",
                default=ui_check.DEFAULT_KEEP_SCREENSHOTS,
                read=lambda config: ui_check.ui_settings(config)["keep_screenshots"],
                applies=APPLIES_NEXT_JOB,
                description="Whether a UI check keeps its screenshots.",
            ),
        ),
    ),
    GroupSpec(
        table="advisor",
        label="Advisor",
        kind=GROUP_KIND_KEYS,
        settings=(
            SettingSpec(
                key="advisor.backend",
                section="advisor",
                name="backend",
                type="choice",
                default=None,
                choices=_backend_names,
                read=lambda config: _advisor(config).backend,
                applies=APPLIES_NEXT_JOB,
                description="The AI tool that is the advisor; the `advisor set` command writes it.",
            ),
            SettingSpec(
                key="advisor.model",
                section="advisor",
                name="model",
                type="string",
                default=None,
                read=lambda config: _advisor(config).model,
                applies=APPLIES_NEXT_JOB,
                description="The advisor's model alias, or empty to let its CLI choose.",
            ),
            SettingSpec(
                key="advisor.weekly_report",
                section="advisor",
                name="weekly_report",
                type="boolean",
                # The file's `weekly_report` is tri-state (unset, true, false) and unset means on, so the effective
                # value is the program's own reader for it: a boolean, never `None`.
                default=True,
                read=lambda config: _advisor(config).weekly_report_enabled,
                applies=APPLIES_NEXT_JOB,
                description="Whether the weekly job asks the advisor for a report; empty means on.",
            ),
            SettingSpec(
                key="advisor.permission_mode",
                section="advisor",
                name="permission_mode",
                type="choice",
                # The file's `permission_mode` is unset until the owner chooses one, and unset means Read, so the
                # effective value is the program's own reader for it: a mode name, never `None`.
                default=advisor_permissions.MODE_READ,
                choices=_permission_mode_choices,
                read=lambda config: _advisor(config).mode,
                applies=APPLIES_NEXT_JOB,
                description=(
                    "What the GUI's advisor may do on this computer: read (only reads), manual (asks for every "
                    "action), auto (asks only for locked actions) or full (never asks). Only the modes the installed "
                    "tool supports are offered; read is the default. In auto, a command's text is matched, not its "
                    "effects."
                ),
            ),
            SettingSpec(
                key="advisor.card_expiry",
                section="advisor",
                name="card_expiry",
                type="choice",
                # Unset means `never`: a card waits until the owner answers it (ADR 0020 §4).
                default=advisor_permissions.DEFAULT_CARD_EXPIRY,
                choices=lambda config=None: advisor_permissions.CARD_EXPIRY_CHOICES,
                read=lambda config: _advisor(config).card_expiry_value,
                applies=APPLIES_NEXT_JOB,
                description=(
                    "How long a permission card waits for the owner before it closes expired: 10m, 1h, 24h or never. "
                    "The default is never, so a card waits until the owner answers it."
                ),
            ),
            SettingSpec(
                key="advisor.workspace",
                section="advisor",
                name="workspace",
                type="string_list",
                default=[],
                check=_workspace_reason,
                read=lambda config: list(_advisor(config).workspace_folders),
                applies=APPLIES_NEXT_JOB,
                description=(
                    "The folders the advisor may work in, in every mode but Read: absolute paths that exist, never "
                    "the data directory or a folder inside it, a filesystem root or the home folder itself."
                ),
            ),
        ),
        extra=_advisor_permission_document,
    ),
    GroupSpec(
        table="backends",
        label="Backends",
        kind=GROUP_KIND_MAP,
        entry_schema=_backend_schema(),
    ),
    GroupSpec(
        table="benchmark",
        label="Benchmarks",
        kind=GROUP_KIND_KEYS,
        settings=(
            SettingSpec(
                key="benchmark.lock_wait_seconds",
                section="benchmark",
                name="lock_wait_seconds",
                type="integer",
                default=benchmark_settings.DEFAULT_LOCK_WAIT_SECONDS,
                minimum=benchmark_settings.MIN_LOCK_WAIT_SECONDS,
                maximum=benchmark_settings.MAX_LOCK_WAIT_SECONDS,
                read=lambda config: benchmark_settings.benchmark_settings(config)["lock_wait_seconds"],
                applies=APPLIES_NEXT_JOB,
                description="How many seconds a job waits for another measurement to finish before it is put off.",
            ),
        ),
    ),
    GroupSpec(
        table="budget",
        label="Budgets",
        kind=GROUP_KIND_MAP,
        entry_schema=(
            FieldSpec(
                name="max_requests",
                type="integer",
                description="Requests one job of this kind may make in this pool.",
            ),
            FieldSpec(
                name="max_tokens",
                type="integer",
                description="Tokens one job of this kind may spend in this pool.",
            ),
            FieldSpec(
                name="max_cost_usd",
                type="number",
                description="Dollars one job of this kind may spend in this pool.",
            ),
        ),
        read_entries=_budget_entries,
        write_entries=_budget_table,
        entry_path=_split_once,
    ),
    GroupSpec(
        table="discovery",
        label="Discovery",
        kind=GROUP_KIND_KEYS,
        settings=(
            SettingSpec(
                key="discovery.max_age_hours",
                section="discovery",
                name="max_age_hours",
                type="number",
                default=discovery.DEFAULT_MAX_SNAPSHOT_AGE_HOURS,
                read=lambda config: _discovery(config).max_age_hours,
                applies=APPLIES_NEXT_JOB,
                description="Hours after which the scan of tools and models is out of date.",
            ),
        ),
    ),
    GroupSpec(
        table="mcp",
        label="MCP",
        kind=GROUP_KIND_KEYS,
        settings=(
            SettingSpec(
                key="mcp.apply",
                section="mcp",
                name="apply",
                type="boolean",
                default=True,
                read=_mcp_apply,
                applies=APPLIES_NEXT_JOB,
                description="Whether the MCP server offers the execution tools.",
            ),
        ),
    ),
    GroupSpec(
        table="policy",
        label="Policy",
        kind=GROUP_KIND_KEYS,
        settings=(
            SettingSpec(
                key="policy.never_worker",
                section="policy",
                name="never_worker",
                type="string_list",
                default=[],
                choices=_backend_names,
                read=lambda config: sorted(_policy(config).never_worker),
                applies=APPLIES_NEXT_JOB,
                description="Backends never used as workers; the advisor may still be one of them.",
            ),
            SettingSpec(
                key="policy.deny_families",
                section="policy",
                name="deny_families",
                type="string_list",
                default=[],
                read=lambda config: _deny_families(_policy(config).deny_families),
                applies=APPLIES_NEXT_JOB,
                description="Model families to deny, as backend:family refs.",
                check=_family_ref_reason,
                to_file=_deny_families_table,
            ),
            SettingSpec(
                key="policy.deny_models",
                section="policy",
                name="deny_models",
                type="string_list",
                default=[],
                read=lambda config: sorted(_policy(config).deny_models),
                applies=APPLIES_NEXT_JOB,
                description="Models to deny, as backend:model refs.",
                check=_model_ref_reason,
            ),
            SettingSpec(
                key="policy.free_plan",
                section="policy",
                name="free_plan",
                type="choice",
                default="reserve",
                choices=lambda config: eligibility.FREE_PLAN_MODES,
                read=lambda config: _policy(config).free_plan,
                applies=APPLIES_NEXT_JOB,
                description="What a subscription on a free plan is: a reserve, excluded, or allowed.",
            ),
            SettingSpec(
                key="policy.spillover_backends",
                section="policy",
                name="spillover_backends",
                type="string_list",
                default=list(eligibility.DEFAULT_SPILLOVER_BACKENDS),
                choices=_backend_names,
                read=lambda config: sorted(_policy(config).spillover_backends),
                applies=APPLIES_NEXT_JOB,
                description=(
                    "Never-worker backends that work anyway: ranked in the top tiers, and used in the entry tiers "
                    "only when the candidates above them run out of quota."
                ),
            ),
            SettingSpec(
                key="policy.min_relative_capacity",
                section="policy",
                name="min_relative_capacity",
                type="number",
                default=eligibility.DEFAULT_MIN_RELATIVE_CAPACITY,
                minimum=0.0,
                maximum=1.0,
                read=lambda config: _policy(config).min_relative_capacity,
                applies=APPLIES_NEXT_JOB,
                description=(
                    "Leaves out the models of a small quota pool: the threshold is its weekly capacity as a fraction "
                    "of the same tool's largest pool. 0 turns the rule off."
                ),
            ),
            SettingSpec(
                key="policy.min_calls_per_window",
                section="policy",
                name="min_calls_per_window",
                type="integer",
                default=eligibility.DEFAULT_MIN_CALLS_PER_WINDOW,
                minimum=0,
                read=lambda config: _policy(config).min_calls_per_window,
                applies=APPLIES_NEXT_JOB,
                description=(
                    "Calls the longest window of a quota pool must hold, measured from the quota samples, before its "
                    "models may work; 0, the default, turns this absolute rule off."
                ),
                check=_calls_per_window_reason,
            ),
        ),
    ),
    GroupSpec(
        table="profiles",
        label="Audit profiles",
        kind=GROUP_KIND_MAP,
        entry_schema=(
            FieldSpec(
                name="extends",
                type="string",
                description="The built-in or user profile this one starts from.",
            ),
            FieldSpec(
                name="name",
                type="string",
                description="The profile's name; the table key is the name, so this only has to agree with it.",
            ),
            FieldSpec(
                name="purpose",
                type="string",
                required=True,
                description="The one line the terminal picker shows.",
            ),
            FieldSpec(
                name="scope",
                type="choice",
                required=True,
                choices=lambda: SCOPES,
                description="What the audit reads: the whole repository or the diff.",
            ),
            FieldSpec(
                name="discovery_tier",
                type="choice",
                required=True,
                choices=lambda: DISCOVERY_TIERS,
                description="How deep discovery looks.",
            ),
            FieldSpec(
                name="evidence",
                type="string_list",
                required=True,
                choices=lambda: EVIDENCE_CLASSES,
                description="The evidence classes the profile accepts.",
            ),
            FieldSpec(
                name="time_target_minutes",
                type="integer",
                required=True,
                description="The profile's time target, in minutes.",
            ),
            FieldSpec(
                name="program_checks",
                type="string_list",
                required=True,
                description="The catalog checks the program runs itself.",
            ),
            FieldSpec(
                name="tool_checks",
                type="string_list",
                required=True,
                description="The catalog checks a pinned tool runs.",
            ),
            FieldSpec(
                name="passes",
                type="table_list",
                required=True,
                description="The model passes, each with a key, a title and the checks it runs.",
            ),
        ),
    ),
    GroupSpec(
        table="quota",
        label="Quota reserves",
        kind=GROUP_KIND_MAP,
        entry_schema=(
            FieldSpec(
                name="percent",
                type="integer",
                required=True,
                description="The share of the pool's remaining window kept for the kinds below.",
            ),
            FieldSpec(
                name="for",
                type="string_list",
                required=True,
                choices=lambda: budget.KINDS,
                description="The budget kinds the reserve is kept for.",
            ),
        ),
        read_entries=_quota_entries,
        write_entries=lambda entries: {"reserve": dict(entries)},
        entry_path=lambda name: ("reserve", name),
    ),
    GroupSpec(
        table="repair",
        label="Repair",
        kind=GROUP_KIND_KEYS,
        settings=(
            SettingSpec(
                key="repair.max_attempts",
                section="repair",
                name="max_attempts",
                type="integer",
                default=repair_settings.DEFAULT_MAX_ATTEMPTS,
                minimum=1,
                read=lambda config: _repair(config).max_attempts,
                applies=APPLIES_NEXT_JOB,
                description="Attempts per candidate model.",
            ),
            SettingSpec(
                key="repair.max_changed_files",
                section="repair",
                name="max_changed_files",
                type="integer",
                default=repair_settings.DEFAULT_MAX_CHANGED_FILES,
                minimum=1,
                read=lambda config: _repair(config).max_changed_files,
                applies=APPLIES_NEXT_JOB,
                description="Files one fix may change before it is refused.",
            ),
            SettingSpec(
                key="repair.max_diff_lines",
                section="repair",
                name="max_diff_lines",
                type="integer",
                default=repair_settings.DEFAULT_MAX_DIFF_LINES,
                minimum=1,
                read=lambda config: _repair(config).max_diff_lines,
                applies=APPLIES_NEXT_JOB,
                description="Diff lines one fix may carry before it is refused.",
            ),
            SettingSpec(
                key="repair.escalate",
                section="repair",
                name="escalate",
                type="choice",
                default=repair_settings.DEFAULT_ESCALATE,
                choices=lambda config: repair_settings.ESCALATE_MODES,
                read=lambda config: _repair(config).escalate,
                applies=APPLIES_NEXT_JOB,
                description="What happens when every regular candidate gave up.",
            ),
            SettingSpec(
                key="repair.repro_max_candidates",
                section="repair",
                name="repro_max_candidates",
                type="integer",
                default=repair_settings.DEFAULT_REPRO_MAX_CANDIDATES,
                minimum=repair_settings.MIN_REPRO_MAX_CANDIDATES,
                maximum=repair_settings.MAX_REPRO_MAX_CANDIDATES,
                read=lambda config: _repair(config).repro_max_candidates,
                applies=APPLIES_NEXT_JOB,
                description="How many ranked candidates the repro phase tries.",
            ),
        ),
    ),
    GroupSpec(
        table="upkeep",
        label="Upkeep",
        kind=GROUP_KIND_KEYS,
        settings=(
            SettingSpec(
                key="upkeep.enabled",
                section="upkeep",
                name="enabled",
                type="boolean",
                default=True,
                read=lambda config: _upkeep_table(config).enabled,
                # The Engine reads it every hour, at the start of the pass it is about to run.
                applies=APPLIES_NEXT_JOB,
                description="Whether the program repairs and tunes what it can by itself.",
            ),
        ),
    ),
    GroupSpec(
        table="update",
        label="Updates",
        kind=GROUP_KIND_KEYS,
        settings=(
            SettingSpec(
                key="update.mode",
                section="update",
                name="mode",
                type="choice",
                default=updates_module.DEFAULT_MODE,
                choices=lambda config: updates_module.MODES,
                read=lambda config: _update_table(config).mode,
                # The daily check reads the table when it runs, so the next pass uses the new mode.
                applies=APPLIES_NEXT_JOB,
                description="What happens with updates: notify (an alert with a button), auto (installed when no job "
                            "runs) or off (no check).",
            ),
        ),
    ),
    GroupSpec(
        table="tray",
        label="Icon",
        kind=GROUP_KIND_KEYS,
        settings=(
            SettingSpec(
                key="tray.enabled",
                section="tray",
                name="enabled",
                type="boolean",
                default=True,
                read=lambda config: _tray_table(config).enabled,
                # The running Engine looks at the file every ten seconds (ADR 0026 §8).
                applies=APPLIES_IMMEDIATE,
                description="Whether the AGI Maestro icon is shown in the notification area (Windows only).",
            ),
        ),
    ),
    GroupSpec(
        table="rubrics",
        label="Rubrics",
        kind=GROUP_KIND_LIST,
        item_schema=(
            FieldSpec(
                name="id",
                type="string",
                required=True,
                description="1-64 characters of [A-Za-z0-9_-], unique in the table.",
            ),
            FieldSpec(
                name="checks",
                type="string_list",
                description="The catalog checks the rubric adds criteria to; empty means ARCH-RUBRIC.",
            ),
            FieldSpec(
                name="text",
                type="string",
                required=True,
                description="The rule, at most 2000 characters.",
            ),
            FieldSpec(
                name="projects",
                type="string_list",
                description="The projects the rubric applies to; empty means every project.",
            ),
        ),
    ),
    GroupSpec(
        table="benchmarks",
        label="Benchmark declarations",
        kind=GROUP_KIND_LIST,
        item_schema=(
            FieldSpec(name="name", type="string", required=True, description="The benchmark's name."),
            FieldSpec(
                name="argv",
                type="string_list",
                required=True,
                description="The command, as an argument list: no shell, no wrapper, no inline code.",
            ),
            FieldSpec(
                name="parser",
                type="choice",
                required=True,
                choices=lambda: benchmark_declarations.PARSERS,
                description="How the program reads the result.",
            ),
            FieldSpec(name="metric", type="string", required=True, description="The metric the result carries."),
            FieldSpec(
                name="unit",
                type="choice",
                required=True,
                choices=lambda: benchmark_declarations.UNITS,
                description="The unit the metric is expressed in.",
            ),
            FieldSpec(
                name="direction",
                type="choice",
                choices=lambda: benchmark_declarations.DIRECTIONS,
                description="Which way is better; lower by default.",
            ),
            FieldSpec(
                name="budget",
                type="table",
                description="The budget: a stat, a value and a unit.",
            ),
            FieldSpec(name="timeout", type="integer", description="Seconds the benchmark may run."),
            FieldSpec(name="needs_app", type="boolean", description="Whether the project's app must be running."),
            FieldSpec(name="project", type="string", required=True, description="The project the entry belongs to."),
        ),
    ),
    GroupSpec(
        table="ui_flows",
        label="UI flow declarations",
        kind=GROUP_KIND_LIST,
        item_schema=(
            FieldSpec(name="name", type="string", required=True, description="The flow's name."),
            FieldSpec(
                name="start",
                type="string",
                required=True,
                description="The same-origin path the flow starts at.",
            ),
            FieldSpec(
                name="steps",
                type="table_list",
                required=True,
                description="1-20 steps, each exactly one of goto, click, fill, press and expect_status.",
            ),
            FieldSpec(name="timeout", type="integer", description="Seconds the flow may run."),
            FieldSpec(name="project", type="string", required=True, description="The project the entry belongs to."),
        ),
    ),
)


# The bound of what `config.set` and `config.reset` may write: every `keys` setting, in the order the document shows
# them. A key that is not here is refused, so the GUI can never write a table it does not describe.
SETTINGS_ALLOW_LIST: tuple[SettingSpec, ...] = tuple(
    spec for group in SETTINGS_GROUPS if group.kind == GROUP_KIND_KEYS for spec in group.settings
)


def group_for(table: Any) -> GroupSpec:
    """One group of the document, or a :class:`SettingsError` naming the tables there are."""
    name = str(table or "").strip()
    for group in SETTINGS_GROUPS:
        if group.table == name:
            return group
    raise SettingsError(
        f"Unknown table '{table}': the Settings screen offers "
        f"{', '.join(group.table for group in SETTINGS_GROUPS)}."
    )


def spec_for(key: Any) -> SettingSpec:
    """One ``keys`` setting, or a :class:`SettingsError` naming the bound (ADR 0019 §2.3).

    :data:`SETTINGS_ALLOW_LIST` is the bound: a key it does not name is refused, so the GUI can never write a table it
    does not describe.
    """
    name = str(key or "").strip()
    for spec in SETTINGS_ALLOW_LIST:
        if spec.key == name:
            return spec
    raise SettingsError(
        f"Unknown setting '{key}': the GUI may change only the settings of its allow-list, never a credential, a path "
        "or a network endpoint."
    )


def _coerce_scalar(
    spec: SettingSpec, value: Any, config: Mapping[str, Any] | None = None, home: Path | None = None
) -> Any:
    """One value as its type, its bounds and its choices allow; a :class:`SettingsError` says what is wrong.

    ``config`` is the configuration the value would be written into, which is what the setting's own choices read;
    ``home`` is the data directory the caller means, which is what its own check reads.
    """
    if spec.type == "boolean":
        if not isinstance(value, bool):
            raise SettingsError(f"{spec.key} must be true or false, not {value!r}.")
        return value
    if spec.type == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise SettingsError(f"{spec.key} must be a whole number, not {value!r}.")
        if spec.minimum is not None and value < spec.minimum:
            raise SettingsError(f"{spec.key} must be at least {spec.minimum}, not {value}.")
        if spec.maximum is not None and value > spec.maximum:
            raise SettingsError(f"{spec.key} must be at most {spec.maximum}, not {value}.")
        return int(value)
    if spec.type == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise SettingsError(f"{spec.key} must be a number, not {value!r}.")
        number = float(value)
        if number != number or number in (float("inf"), float("-inf")):
            raise SettingsError(f"{spec.key} must be a finite number, not {value!r}.")
        if spec.minimum is not None and number < spec.minimum:
            raise SettingsError(f"{spec.key} must be at least {spec.minimum}, not {value}.")
        if spec.maximum is not None and number > spec.maximum:
            raise SettingsError(f"{spec.key} must be at most {spec.maximum}, not {value}.")
        return number
    if spec.type == "string_list":
        if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
            raise SettingsError(f"{spec.key} must be a list of strings, not {value!r}.")
        items: list[str] = []
        choices = spec.choices(config)
        for raw in value:
            if not isinstance(raw, str) or not raw.strip():
                raise SettingsError(f"{spec.key} must be a list of non-empty strings, not {value!r}.")
            text = raw.strip()
            if choices:
                matched = next((choice for choice in choices if choice.lower() == text.lower()), None)
                if matched is None:
                    raise SettingsError(f"{spec.key} must name one of {', '.join(choices)}, not {raw!r}.")
                text = matched
            if spec.check is not None:
                reason = spec.check(text, home)
                if reason is not None:
                    raise SettingsError(f"{spec.key}: {text!r} {reason}.")
            items.append(text)
        return items
    if not isinstance(value, str):
        raise SettingsError(f"{spec.key} must be text, not {value!r}.")
    text = value.strip()
    if spec.type == "choice":
        choices = spec.choices(config)
        for choice in choices:
            if choice.lower() == text.lower():
                return choice
        raise SettingsError(f"{spec.key} must be one of {', '.join(choices)}, not {value!r}.")
    if spec.type == "url":
        scheme, sep, rest = text.partition("://")
        if not sep or not scheme.strip() or not rest.strip():
            raise SettingsError(f"{spec.key} must be a URL with a scheme and a host, not {value!r}.")
        return text
    if not text:
        raise SettingsError(f"{spec.key} must not be empty.")
    if spec.check is not None:
        reason = spec.check(text, home)
        if reason is not None:
            raise SettingsError(f"{spec.key}: {text!r} {reason}.")
    return text


def coerce_value(
    spec: SettingSpec, value: Any, config: Mapping[str, Any] | None = None, home: Path | None = None
) -> Any:
    """The value a setting accepts, or a :class:`SettingsError` naming what is wrong with it.

    The type, the bounds and the choices are the ones the code defines, so a value the program would refuse is refused
    here, before anything is written (ADR 0019 §2.3). The answer is normalized to what the program's own reader will
    answer back: a choice is returned as the code spells it, a string is stripped, and a list is a list of strings.
    ``config`` is the configuration the value would be written into (its choices read it) and ``home`` the data
    directory the caller means (its check reads it).
    """
    return _coerce_scalar(spec, value, config, home)


def _coerce_field(field: FieldSpec, value: Any, where: str) -> Any:
    """One schema field's value, checked against its type and its choices."""
    if field.type == "boolean":
        if not isinstance(value, bool):
            raise SettingsError(f"{where}.{field.name} must be true or false, not {value!r}.")
        return value
    if field.type == "integer":
        if isinstance(value, bool) or not isinstance(value, int):
            raise SettingsError(f"{where}.{field.name} must be a whole number, not {value!r}.")
        return int(value)
    if field.type == "number":
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            raise SettingsError(f"{where}.{field.name} must be a number, not {value!r}.")
        return float(value)
    if field.type == "string_list":
        if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
            raise SettingsError(f"{where}.{field.name} must be a list of strings, not {value!r}.")
        choices = field.choices()
        items: list[str] = []
        for raw in value:
            if not isinstance(raw, str) or not raw.strip():
                raise SettingsError(f"{where}.{field.name} must be a list of non-empty strings, not {value!r}.")
            text = raw.strip()
            if choices:
                matched = next((choice for choice in choices if choice.lower() == text.lower()), None)
                if matched is None:
                    raise SettingsError(
                        f"{where}.{field.name} must name one of {', '.join(choices)}, not {raw!r}."
                    )
                text = matched
            items.append(text)
        return items
    if field.type == "table":
        if not isinstance(value, Mapping):
            raise SettingsError(f"{where}.{field.name} must be a table, not {value!r}.")
        return _writable(dict(value), f"{where}.{field.name}")
    if field.type == "table_list":
        if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
            raise SettingsError(f"{where}.{field.name} must be a list of tables, not {value!r}.")
        items = []
        for index, item in enumerate(value):
            if not isinstance(item, Mapping):
                raise SettingsError(f"{where}.{field.name}[{index}] must be a table, not {item!r}.")
            items.append(_writable(dict(item), f"{where}.{field.name}[{index}]"))
        return items
    if not isinstance(value, str):
        raise SettingsError(f"{where}.{field.name} must be text, not {value!r}.")
    text = value.strip()
    if field.type == "choice":
        choices = field.choices()
        for choice in choices:
            if choice.lower() == text.lower():
                return choice
        raise SettingsError(f"{where}.{field.name} must be one of {', '.join(choices)}, not {value!r}.")
    if not text:
        raise SettingsError(f"{where}.{field.name} must not be empty.")
    return text


def _writable(value: Any, where: str) -> Any:
    """``value`` as TOML can hold it, or a :class:`SettingsError` naming the part that cannot be written.

    The writer emits a string, a whole number, a number, a boolean, a list and an inline table; anything else (a
    ``None``, a nested list of lists) would be refused after the owner confirmed it, so it is refused here instead.
    """
    if isinstance(value, bool) or isinstance(value, (int, float, str)):
        return value
    if isinstance(value, Mapping):
        return {str(key): _writable(item, f"{where}.{key}") for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_writable(item, f"{where}[{index}]") for index, item in enumerate(value)]
    raise SettingsError(f"{where} cannot be written to config.toml: {value!r}.")


def _coerce_entry(schema: tuple[FieldSpec, ...], entry: Any, where: str) -> dict[str, Any]:
    """One ``map`` entry or one ``list`` item, checked field by field against its schema."""
    if not isinstance(entry, Mapping):
        raise SettingsError(f"{where} must be a table, not {entry!r}.")
    known = {field.name: field for field in schema}
    unknown = sorted(str(key) for key in entry if str(key) not in known)
    if unknown:
        raise SettingsError(f"{where} names {', '.join(unknown)}; the fields are {', '.join(known)}.")
    return {str(key): _coerce_field(known[str(key)], value, where) for key, value in entry.items()}


def coerce_table(group: GroupSpec, value: Any) -> Any:
    """The whole table a ``list`` or ``map`` group accepts, or a :class:`SettingsError` naming what is wrong.

    A ``list`` group takes a list of items and a ``map`` group a mapping of name to entry; each item or entry is
    checked against the group's schema, and the program's own loader for the table is what decides whether the result
    is a table it can read (:func:`validate_table`).
    """
    if group.kind == GROUP_KIND_LIST:
        if isinstance(value, (str, bytes)) or not isinstance(value, (list, tuple)):
            raise SettingsError(f"[{group.table}] must be a list of tables, not {value!r}.")
        return [
            _coerce_entry(group.item_schema, item, f"[{group.table}][{index}]")
            for index, item in enumerate(value)
        ]
    if group.kind == GROUP_KIND_MAP:
        if not isinstance(value, Mapping):
            raise SettingsError(f"[{group.table}] must be a table of entries, not {value!r}.")
        entries: dict[str, Any] = {}
        for raw_name, entry in value.items():
            name = str(raw_name).strip()
            if not name:
                raise SettingsError(f"[{group.table}]: an entry needs a name.")
            entries[name] = _coerce_entry(group.entry_schema, entry, f'[{group.table}."{name}"]')
        return entries
    raise SettingsError(f"[{group.table}] is a table of single settings, not a list or a map.")


def _prospective(config: Mapping[str, Any], section: str, value: Any) -> dict[str, Any]:
    """``config`` with ``[section]`` replaced by ``value``: what the program would read after the write."""
    prospective = copy.deepcopy(dict(config))
    prospective[str(section)] = copy.deepcopy(value)
    return prospective


def _run_loader(section: str, config: Mapping[str, Any], *, where: str) -> Any:
    """The program's own loader for one table, run on a configuration; a refusal names the table."""
    loader = table_loader(section)
    if loader is None:
        return None
    try:
        return loader(config)
    except (ValueError, RuntimeError) as exc:
        raise SettingsError(f"{where}: {exc}") from exc


def file_value(spec: SettingSpec, value: Any) -> Any:
    """The value as ``config.toml`` holds it: the screen's value, or its conversion for a setting that has one."""
    return spec.to_file(value) if spec.to_file is not None else value


def validate_setting(
    spec: SettingSpec, value: Any, config: Mapping[str, Any], *, home: Path | None = None
) -> Any:
    """The value a setting accepts, checked by the program's own loader for its table (ADR 0019 §2.3).

    ``coerce_value`` checks the type, the bounds and the choices; the loader then reads the configuration the write
    would produce, so a value the program would refuse — a model without a backend, a ``[policy]`` key it does not
    know — is refused at the preview and never written. ``home`` is the data directory the caller means, which is what
    ``[advisor] workspace`` is checked against. A write of the advisor's mode or its workspace is also refused when the
    configuration it would produce leaves an acting mode without a usable folder (ADR 0019 §3.2): the owner can never
    save a state in which the panel refuses every turn.
    """
    coerced = coerce_value(spec, value, config, home)
    node = config.get(spec.section) if isinstance(config, Mapping) else None
    table = dict(node) if isinstance(node, Mapping) else {}
    table[spec.name] = file_value(spec, coerced)
    prospective = _prospective(config, spec.section, table)
    _run_loader(spec.section, prospective, where=spec.key)
    _check_advisor_workspace(spec, prospective, home=home)
    return coerced


def validate_reset(spec: SettingSpec, config: Mapping[str, Any], *, home: Path | None = None) -> None:
    """Refuse a reset whose result would leave an acting mode without a usable workspace (ADR 0019 §3.2).

    ``config.reset`` removes one key so the built-in default applies again. Removing the workspace while an acting
    mode is set is the same bad state as writing an empty list, so it is refused the same way; removing the mode
    itself falls back to Read, which needs no folder and is always allowed.
    """
    if spec.key not in ADVISOR_WORKSPACE_KEYS:
        return
    node = config.get(spec.section) if isinstance(config, Mapping) else None
    table = dict(node) if isinstance(node, Mapping) else {}
    table.pop(spec.name, None)
    reason = advisor_workspace_reason(_prospective(config, spec.section, table), home=home)
    if reason is not None:
        raise SettingsError(f"{spec.key}: {reason}.")


def validate_table(group: GroupSpec, value: Any, config: Mapping[str, Any]) -> Any:
    """The whole table a ``list`` or ``map`` group accepts, checked by the program's own loader for it."""
    coerced = coerce_table(group, value)
    if group.kind == GROUP_KIND_MAP:
        written = (group.write_entries or _identity_table)(coerced)
    else:
        written = coerced
    _run_loader(group.table, _prospective(config, group.table, written), where=f"[{group.table}]")
    return coerced


def _engine_table(config: Mapping[str, Any]) -> None:
    """``[engine]``: the three readers the Engine uses. All clamp, so nothing here refuses a value."""
    runner.max_jobs(config)
    engine_audit.max_quota_parks(config)
    _engine_api(config)


def _limits_table(config: Mapping[str, Any]) -> Any:
    """``[limits]``: the program's own reader, which refuses an unknown key or a value outside 60 s - 4 h."""
    return limits_settings.limits_from_config(config)


def _audit_table(config: Mapping[str, Any]) -> None:
    """``[audit]``: the two readers the audit uses; a value that is not what they expect refuses."""
    default_profile_name(config)
    max_advisories(config)


def _advisor_table(config: Mapping[str, Any]) -> Any:
    """``[advisor]``: the program's own reader, which refuses an unknown key, backend or model."""
    return advisor_settings.AdvisorSettings.from_config(config)


def _backends_table(config: Mapping[str, Any]) -> Any:
    """``[backends]``: the program's own reader, which refuses an unknown backend or key."""
    return backend_settings_module.backend_settings(config)


def _benchmark_table(config: Mapping[str, Any]) -> Any:
    """``[benchmark]``: the program's own reader, which refuses an unknown key or a value out of range."""
    return benchmark_settings.benchmark_settings(config)


def _budget_table_loader(config: Mapping[str, Any]) -> Any:
    """``[budget]``: the strict reader ``agimaestro budget show`` runs, which also validates ``[quota.reserve]``."""
    return budget.validate(config)


def _discovery_table(config: Mapping[str, Any]) -> Any:
    """``[discovery]``: the program's own reader, which refuses an unknown key or a value that is not positive."""
    return discovery.DiscoverySettings.from_config(config)


def _mcp_table(config: Mapping[str, Any]) -> bool:
    """``[mcp]``: the program's own reader; it falls back to the default rather than refusing a value."""
    return _mcp_apply(config)


def _policy_table(config: Mapping[str, Any]) -> Any:
    """``[policy]``: the program's own reader, which refuses an unknown key or a value it cannot read."""
    return eligibility.UserPolicy.from_config(config)


def _profiles_table(config: Mapping[str, Any]) -> Any:
    """``[profiles]``: the program's own reader, which refuses an unknown field, a bad value or a broken ``extends``."""
    return validate_user_profiles(config)


def _quota_table(config: Mapping[str, Any]) -> Any:
    """``[quota.reserve]``: the program's own reader, which refuses a percent out of range or an unknown kind."""
    return quota_reserve.validate(config)


def _repair_table(config: Mapping[str, Any]) -> Any:
    """``[repair]``: the program's own reader, which refuses an unknown key or a value out of range."""
    return repair_settings.RepairSettings.from_config(config)


def _upkeep_table(config: Mapping[str, Any]) -> Any:
    """``[upkeep]``: the program's own reader, which refuses an unknown key or a value that is not a boolean."""
    from agi_maestro.upkeep import checker as upkeep_checker

    return upkeep_checker.UpkeepSettings.from_config(config)


def _update_table(config: Mapping[str, Any]) -> Any:
    """``[update]``: the program's own reader, which refuses an unknown key or an unknown mode."""
    return updates_module.UpdateSettings.from_config(config)


def _tray_table(config: Mapping[str, Any]) -> Any:
    """``[tray]``: the program's own reader, which refuses an unknown key or a value that is not a boolean."""
    from agi_maestro.tray import launch as tray_launch

    return tray_launch.TraySettings.from_config(config)


def _raw_list(config: Mapping[str, Any], table: str) -> Any:
    """One array-of-tables of a configuration, as the file holds it."""
    node = config.get(table) if isinstance(config, Mapping) else None
    return [] if node is None else node


def _refuse_refused(source: Any, table: str) -> Any:
    """A parsed source whose entries the program refused is a refusal of the table the GUI would write."""
    if source.error:
        raise SettingsError(f"[{table}]: {source.error}")
    if source.refused:
        reasons = "; ".join(str(entry.get("reason") or "") for entry in source.refused[:3])
        raise SettingsError(f"[{table}]: {reasons}")
    return source


def _rubrics_table(config: Mapping[str, Any]) -> Any:
    """``[[rubrics]]``: the program's own parser, which reports every entry it refuses."""
    source = rubrics.parse_rubrics({"rubrics": _raw_list(config, "rubrics")}, source=rubrics.USER_SOURCE)
    return _refuse_refused(source, "rubrics")


def _benchmarks_table(config: Mapping[str, Any]) -> Any:
    """``[[benchmarks]]``: the program's own parser, which reports every entry it refuses."""
    source = benchmark_declarations.parse_benchmarks(
        {"benchmarks": _raw_list(config, "benchmarks")}, source=rubrics.USER_SOURCE
    )
    return _refuse_refused(source, "benchmarks")


def _ui_flows_table(config: Mapping[str, Any]) -> Any:
    """``[[ui_flows]]``: the program's own parser, which reports every entry it refuses."""
    source = benchmark_declarations.parse_benchmarks(
        {"ui_flows": _raw_list(config, "ui_flows")}, source=rubrics.USER_SOURCE
    )
    return _refuse_refused(source, "ui_flows")


# The program's own loader for each table the document names (ADR 0019 §2.3): it takes the loaded configuration and
# raises when the table holds a value the program would refuse. `config_edit` runs it on the new text before it
# replaces the file, so a configuration the program cannot read is never written.
TABLE_LOADERS: dict[str, Callable[[Mapping[str, Any]], Any]] = {
    "engine": _engine_table,
    "audit": _audit_table,
    "limits": _limits_table,
    "learning": learning.learning_settings,
    "notifications": notifications.settings_from_config,
    "maintenance": maintenance.maintenance_settings,
    "runtime": runtime_settings,
    "retention": maintenance.retention_settings,
    "ui": ui_check.ui_settings,
    "advisor": _advisor_table,
    "backends": _backends_table,
    "benchmark": _benchmark_table,
    "budget": _budget_table_loader,
    "discovery": _discovery_table,
    "mcp": _mcp_table,
    "policy": _policy_table,
    "profiles": _profiles_table,
    "quota": _quota_table,
    "repair": _repair_table,
    "upkeep": _upkeep_table,
    "update": _update_table,
    "tray": _tray_table,
    "rubrics": _rubrics_table,
    "benchmarks": _benchmarks_table,
    "ui_flows": _ui_flows_table,
}


def table_loader(section: str) -> Callable[[Mapping[str, Any]], Any] | None:
    """The program's own loader for one table of ``config.toml``, or ``None`` when the document names no table."""
    return TABLE_LOADERS.get(str(section))


def group_items(group: GroupSpec, config: Mapping[str, Any]) -> list[Any]:
    """A ``list`` group's items as the document shows them (the confirmation's "before")."""
    return [_json_value(item) for item in _raw_list(config, group.table)]


def group_entries(group: GroupSpec, config: Mapping[str, Any]) -> dict[str, Any]:
    """A ``map`` group's entries as the document shows them (the confirmation's "before")."""
    reader = group.read_entries or _table_entries(group.table)
    return {str(name): _json_value(entry) for name, entry in reader(config).items()}


def settings_document(
    config: Mapping[str, Any] | None = None, *, home: Path | None = None
) -> dict[str, Any]:
    """The effective configuration the Settings screen shows (ADR 0019 §2.3).

    ``config`` is the loaded ``config.toml``; without it the program's own file is read, with the values it tuned for
    itself under it (``paths.load_config(home=home)``, ADR 0025 §2). A table or a value the program would refuse is a
    :class:`SettingsError` naming the table. ``home`` is the data directory the caller means — the Engine's own when the
    API builds the document — so ``[advisor] workspace`` is checked against it rather than the platform's default, and
    the learned value of a setting is read from it: a screen that showed the default home's values beside another
    home's source would name a value it does not show.

    ``groups`` is the document the screen edits, one entry per table. ``settings`` is the flat view of every ``keys``
    setting, in the same order, which is what the phase-8 screen's table reads; ``count`` is its length.
    """
    if config is None:
        loaded: Mapping[str, Any] = paths.load_config(home=home)
        file_document: Mapping[str, Any] = file_config()
    else:
        loaded = config
        file_document = config  # the caller hands the file's own document, which is what a source is read from
    if not isinstance(loaded, Mapping):
        loaded = {}
    if not isinstance(file_document, Mapping):
        file_document = {}
    groups = [_group_document(group, loaded, home, file_document=file_document) for group in SETTINGS_GROUPS]
    settings = [one for group in groups if group["kind"] == GROUP_KIND_KEYS for one in group["settings"]]
    return {"groups": groups, "settings": settings, "count": len(settings)}


def file_config() -> dict[str, Any]:
    """``config.toml`` alone, without the values the program tuned for itself: what a source is read from."""
    try:
        return paths.load_config(paths.config_path())
    except (OSError, ValueError):
        return {}


def documents(home: Path | None = None) -> tuple[dict[str, Any], dict[str, Any]]:
    """The effective configuration and the file's own: the pair a reader needs to tell the owner's value from a
    learned one (ADR 0025 §2). An unreadable file is an empty one, never an error, so a screen still loads."""
    try:
        loaded = paths.load_config(home=home)
    except (OSError, ValueError):
        loaded = {}
    return loaded, file_config()


def _group_document(
    group: GroupSpec, config: Mapping[str, Any], home: Path | None = None, *,
    file_document: Mapping[str, Any] | None = None,
) -> dict[str, Any]:
    """One table as the screen shows it: its keys, its items or its entries, and the schema of one item or entry."""
    document: dict[str, Any] = {"table": group.table, "label": group.label, "kind": group.kind}
    # The loader runs first: a table the program cannot read is a refusal of the whole document, never a silently
    # defaulted group. A key no setting reads (a typing slip in [limits]) is only seen by the loader.
    _run_loader(group.table, config, where=f"[{group.table}]")
    if group.kind == GROUP_KIND_KEYS:
        document["settings"] = [
            _setting_document(spec, config, home, file_document=file_document) for spec in group.settings
        ]
        if group.extra is not None:
            document.update(group.extra(config))
        return document
    if group.kind == GROUP_KIND_LIST:
        document["items"] = group_items(group, config)
        document["item_schema"] = [_field_document(field) for field in group.item_schema]
        return document
    document["entries"] = group_entries(group, config)
    document["entry_schema"] = [_field_document(field) for field in group.entry_schema]
    return document


def _field_document(field: FieldSpec) -> dict[str, Any]:
    """One schema field: its name, its type, whether the form asks for it, its choices and what it means."""
    document: dict[str, Any] = {
        "name": field.name,
        "type": field.type,
        "required": bool(field.required),
        "description": field.description,
    }
    choices = field.choices()
    if choices:
        document["choices"] = list(choices)
    return document


def _json_value(value: Any) -> Any:
    """One value as JSON: a tuple is a list, and a mapping keeps its keys as strings."""
    if isinstance(value, Mapping):
        return {str(key): _json_value(item) for key, item in value.items()}
    if isinstance(value, (list, tuple)):
        return [_json_value(item) for item in value]
    return value


def _setting_document(
    spec: SettingSpec, config: Mapping[str, Any], home: Path | None = None, *, file_document: Mapping[str, Any] | None = None
) -> dict[str, Any]:
    """One setting: its key, its effective value, its default, where the value comes from, its type and its bounds.

    A value the program chose for itself says so: ``source`` is ``learned``, and the entry carries the ``reason`` and
    the ``set_at`` date the journal recorded, which is what the screen shows beside it (ADR 0025 §2).
    """
    source = source_of(spec, config, home, file_document=file_document)
    document: dict[str, Any] = {
        "key": spec.key,
        "value": _json_value(effective_value(spec, config)),
        "default": _json_value(spec.default),
        "source": source,
        "type": spec.type,
        "applies": spec.applies,
        "description": spec.description,
    }
    if source == "learned":
        learned_entry = upkeep_learned.entry(spec.key, home)
        if learned_entry is not None:
            document["reason"] = str(learned_entry.get("reason") or "")
            document["set_at"] = learned_entry.get("set_at")
    if spec.minimum is not None:
        document["minimum"] = spec.minimum
    if spec.maximum is not None:
        document["maximum"] = spec.maximum
    choices = spec.choices(config)
    if choices:
        document["choices"] = list(choices)
    return document


def effective_value(spec: SettingSpec, config: Mapping[str, Any]) -> Any:
    """The setting's effective value, read by the program's own reader; a refusal names the setting."""
    try:
        return spec.read(config)
    except (ValueError, RuntimeError) as exc:
        raise SettingsError(f"{spec.key}: {exc}") from exc


def source_of(
    spec: SettingSpec,
    config: Mapping[str, Any],
    home: Path | None = None,
    *,
    file_document: Mapping[str, Any] | None = None,
) -> str:
    """Where the effective value comes from: ``config``, ``learned`` or ``default``.

    ``config`` is the configuration the value was read from and ``file_document`` is ``config.toml`` alone — without it
    ``config`` is taken to be the file. The distinction is what tells a value the owner wrote from one the program
    chose for itself: ``paths.load_config`` lays the learned values under the file, so a key that is in the effective
    document and not in the file is ``learned`` (ADR 0025 §2), and the owner's own value always wins.
    """
    file_part = file_document if file_document is not None else config
    node = file_part.get(spec.section) if isinstance(file_part, Mapping) else None
    if isinstance(node, Mapping) and spec.name in node:
        return "config"
    if upkeep_learned.entry(spec.key, home) is not None:
        return "learned"
    return "default"
