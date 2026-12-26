"""The owner's pins for the routing table: ``[routing.pins]`` of ``config.toml`` (ADR 0011 §11).

A pin is the owner's own decision, written in a file the program reads and never rewrites by itself:

.. code-block:: toml

    [routing.pins]
    ENTRY = ["agy:gemini-4-hydrogen-medium"]
    STANDARD = ["agy:gemini-4-hydrogen-high", "vibe:glm-5-3"]
    CRITICAL = ["agy:gemini-4-neon-high", "claude:opus"]
    CATASTROPHIC = ["agy:gemini-4-neon-high"]

One key per tier, the value an **ordered** list of model refs. The proposal builder puts a tier's pinned refs
first, in the order written, and fills the remaining places of the tier with its automatic ranking
(``model_routing_proposals.build_v2_proposal``), so the pins decide what the table looks like and the ranking only
fills in what the owner left open.

- **Validation on load.** Every tier name must be one of the four (:data:`TIERS`), the value must be a list, and
  every ref must be a well-formed model ref (``agy:gemini-4-hydrogen-high`` or a bare slug, which is an ``agy``
  ref). An unknown key, a value that is not a list, a repeated ref or a ref that does not parse is a
  :class:`PinError`, which is a configuration error with a clear message — the same treatment the other tables of
  ``config.toml`` get. Nothing here discovers a model, calls a model or reads the database: a pin may name a model
  that no backend offers today, and the proposal says so instead of the pin disappearing.
- **Only two commands write it.** :func:`set_pin` and :func:`unpin` (behind ``agimaestro models pin`` and
  ``agimaestro models unpin``, or the GUI's ``routing.pins.set``), through
  :func:`agi_maestro.config_edit.set_sub_table` — the writer that replaces one nested table, keeps every other line
  and reads the result back with the program's own loader before it replaces the file.
- **A pin change proposes at once.** The callers (``cli._models_command`` and the GUI's ``routing.pins.set``) run
  ``model_ops.propose_document`` after a change, so the table follows the pins without waiting for a sync, and the
  automatic approval of ADR 0011 §8 activates the new table when it is on.
"""

from __future__ import annotations

from pathlib import Path
from typing import Any, Iterable, Mapping

from agi_maestro import config_edit, paths
from agi_maestro.model_registry import ModelRefError, RoutingTier, qualify_model

# The table the pins live in: ``[routing.pins]`` of config.toml.
CONFIG_SECTION = "routing"
CONFIG_TABLE = "pins"
CONFIG_KEY = f"{CONFIG_SECTION}.{CONFIG_TABLE}"
# The tiers a pin may name, in the routing table's own order.
TIERS: tuple[str, ...] = tuple(tier.value for tier in RoutingTier)


class PinError(ValueError):
    """The pins table cannot be read or written: an unknown tier, a malformed ref, a value that is not a list.

    It is a configuration error, not a policy refusal: the message names the table, the tier and what is wrong with
    it, so a hand-edited ``config.toml`` says what to fix.
    """


def tier_name(value: Any) -> str:
    """One tier name as the table writes it, or a :class:`PinError` naming the four there are."""
    text = str(value or "").strip()
    upper = text.upper()
    if upper not in TIERS:
        raise PinError(f"{CONFIG_KEY}: unknown tier '{text}'; use one of {', '.join(TIERS)}.")
    return upper


def _table(config: Mapping[str, Any] | None) -> Mapping[str, Any]:
    """The ``[routing.pins]`` table of one parsed configuration, ``{}`` when the file has none."""
    if config is None:
        config = paths.load_config()
    root = config.get(CONFIG_SECTION)
    if root is None:
        return {}
    if not isinstance(root, Mapping):
        raise PinError(f"[{CONFIG_SECTION}] is not a table in config.toml; it cannot hold [{CONFIG_KEY}].")
    table = root.get(CONFIG_TABLE)
    if table is None:
        return {}
    if not isinstance(table, Mapping):
        raise PinError(f"[{CONFIG_KEY}] must be a table of tiers, one ordered list of model refs per tier.")
    return table


def _refs(tier: str, value: Any) -> tuple[str, ...]:
    """One tier's refs: a list of well-formed model refs, qualified and in the order written."""
    if isinstance(value, str) or not isinstance(value, Iterable):
        raise PinError(
            f"{CONFIG_KEY}.{tier} must be an ordered list of model refs, e.g. {tier} = [\"agy:gemini-4-neon-high\"]."
        )
    refs: list[str] = []
    for item in value:
        if not isinstance(item, str):
            raise PinError(f"{CONFIG_KEY}.{tier}: every entry must be a model ref, not {item!r}.")
        try:
            ref = qualify_model(item.strip())
        except ModelRefError as exc:
            raise PinError(f"{CONFIG_KEY}.{tier}: '{item}' is not a model ref: {exc}") from exc
        if ref in refs:
            raise PinError(f"{CONFIG_KEY}.{tier} names {ref} twice.")
        refs.append(ref)
    return tuple(refs)


def load_pins(config: Mapping[str, Any] | None = None) -> dict[str, tuple[str, ...]]:
    """The pins of one configuration, validated: ``{tier: (qualified refs, ...)}`` in the tier order.

    ``config`` is the parsed ``config.toml``; without it the program's own file is read. A tier the file does not
    name is absent (it has no pin, so its automatic ranking decides), and a file without the table answers ``{}``.
    Anything the program cannot read as pins is a :class:`PinError` with the reason, never a silently empty answer.
    """
    table = _table(config)
    pins: dict[str, tuple[str, ...]] = {}
    seen: dict[str, str] = {}
    for key, value in table.items():
        tier = tier_name(key)
        if tier in seen:
            raise PinError(f"{CONFIG_KEY} names the tier {tier} twice ('{seen[tier]}' and '{key}').")
        seen[tier] = str(key)
        pins[tier] = _refs(tier, value)
    return {tier: pins[tier] for tier in TIERS if tier in pins}


def _pins_of(path: Path) -> dict[str, tuple[str, ...]]:
    """The table of one file, as the program reads it: the answer a write reports after its read-back."""
    return load_pins(paths.load_config(path))


def validate_pins(config: Mapping[str, Any]) -> dict[str, tuple[str, ...]]:
    """The loader ``config_edit`` runs on the new text before it replaces ``config.toml``: the pins, or a refusal."""
    return load_pins(config)


def as_table(pins: Mapping[str, Any]) -> dict[str, list[str]]:
    """The pins in the file's own shape: ``{tier: [refs]}``, validated, the tiers that hold at least one ref.

    A tier the mapping names with an empty list has no pin, and the file says nothing about it: writing
    ``ENTRY = []`` would leave a line that means nothing and that the next read has to drop again.
    """
    table: dict[str, list[str]] = {}
    for key, value in pins.items():
        tier = tier_name(key)
        if tier in table:
            raise PinError(f"{CONFIG_KEY} names the tier {tier} twice.")
        refs = list(_refs(tier, value))
        if refs:
            table[tier] = refs
    return {tier: table[tier] for tier in TIERS if tier in table}


def write_pins(pins: Mapping[str, Any], *, path: Path | None = None) -> Path:
    """Write the whole ``[routing.pins]`` table through ``config_edit``, keeping every other line of the file.

    ``pins`` is the table as the caller means it (``{tier: [refs]}``), and it is validated before anything is
    written. An empty mapping removes the table, header and all, so a file with no pins reads exactly like a file
    that never had any. The file is read back and validated by :func:`load_pins` before it replaces ``config.toml``.
    """
    table = as_table(pins)
    target = Path(path) if path is not None else None
    if not table:
        return config_edit.remove_table(CONFIG_SECTION, CONFIG_TABLE, path=target, validate=validate_pins)
    return config_edit.set_sub_table(
        CONFIG_SECTION, CONFIG_TABLE, table, path=target, validate=validate_pins
    )


def set_pin(
    tier: Any, ref: Any, *, position: int | None = None, path: Path | None = None
) -> dict[str, Any]:
    """Add a pin, or move one that is already there, and write the table.

    ``position`` is 1-based and clamps into the tier's own list; without it a new pin is appended and a pin that is
    already in the tier keeps its place (so ``pin TIER=REF`` twice changes nothing). The answer is the table after
    the change and where the ref ended up.
    """
    name = tier_name(tier)
    try:
        qualified = qualify_model(str(ref or "").strip())
    except ModelRefError as exc:
        raise PinError(f"'{ref}' is not a model ref: {exc}") from exc
    pins = load_pins()
    refs = [one for one in pins.get(name, ()) if one != qualified]
    if position is None:
        if qualified in pins.get(name, ()):
            refs.insert(list(pins[name]).index(qualified), qualified)
        else:
            refs.append(qualified)
    else:
        index = max(0, min(len(refs), int(position) - 1))
        refs.insert(index, qualified)
    updated = {tier_key: list(value) for tier_key, value in pins.items()}
    updated[name] = refs
    target = write_pins(updated, path=path)
    return {
        "status": "PINNED",
        "tier": name,
        "ref": qualified,
        "position": refs.index(qualified) + 1,
        "pins": as_table(_pins_of(target)),
        "path": str(target),
    }


def unpin(tier: Any, ref: Any = None, *, path: Path | None = None) -> dict[str, Any]:
    """Remove one pin of a tier, or the whole tier when no ref is named, and write the table.

    Unpinning what is not pinned changes nothing and says so: the table is only written when a pin really left it.
    """
    name = tier_name(tier)
    pins = load_pins()
    if name not in pins:
        return {"status": "NOT_PINNED", "tier": name, "ref": None, "pins": as_table(pins)}
    if ref is None or not str(ref).strip():
        updated = {tier_key: list(value) for tier_key, value in pins.items()}
        updated.pop(name, None)
        target = write_pins(updated, path=path)
        return {
            "status": "UNPINNED",
            "tier": name,
            "ref": None,
            "removed": list(pins[name]),
            "pins": as_table(_pins_of(target)),
            "path": str(target),
        }
    try:
        qualified = qualify_model(str(ref).strip())
    except ModelRefError as exc:
        raise PinError(f"'{ref}' is not a model ref: {exc}") from exc
    if qualified not in pins[name]:
        return {"status": "NOT_PINNED", "tier": name, "ref": qualified, "pins": as_table(pins)}
    updated = {tier_key: [one for one in value if one != qualified] for tier_key, value in pins.items()}
    updated = {tier_key: value for tier_key, value in updated.items() if value}
    target = write_pins(updated, path=path)
    return {
        "status": "UNPINNED",
        "tier": name,
        "ref": qualified,
        "removed": [qualified],
        "pins": as_table(_pins_of(target)),
        "path": str(target),
    }


def parse_assignment(text: Any) -> tuple[str, str]:
    """``TIER=REF`` as ``(tier, ref)``, or a :class:`PinError` naming the shape the command takes."""
    raw = str(text or "").strip()
    tier, separator, ref = raw.partition("=")
    if not separator or not tier.strip() or not ref.strip():
        raise PinError(f"expected TIER=REF, got '{raw}' (e.g. CRITICAL=agy:gemini-4-neon-high).")
    return tier_name(tier), ref.strip()


def pins_document(pins: Mapping[str, Iterable[str]] | None = None) -> dict[str, Any]:
    """The pins as a document: the table and, per tier, the ordered refs the owner pinned."""
    table = as_table(pins) if pins is not None else as_table(load_pins())
    return {"tiers": table, "count": sum(len(refs) for refs in table.values())}
