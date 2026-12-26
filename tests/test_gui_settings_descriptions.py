"""ADR 0018/ADR 0019 §2.3: every description the Settings screen shows is in the owner's language.

The server sends each setting's and each schema field's description as an English sentence, and the screen says it in
the owner's language when the catalog has the key for it: ``settings.desc.<dotted key>`` for a setting and
``settings.fieldDesc.<table>.<field>`` for a schema field (``settings.fieldDesc.<table>.<type>`` for the ``backends``
schema, which is generated from the registry instead of declared field by field).

This module pins the promise from both ends:

- **the document**: every setting of ``gui_settings.settings_document()`` and every field of every group's
  ``item_schema``/``entry_schema`` has a catalog key in ``en.json`` and ``tr.json``, the English entry is the Python
  string itself, and the Turkish one is a translation (not the English sentence again), so a description added later
  cannot ship untranslated;
- **the screen**: ``screens/settings.js`` resolves both through the helpers, at every place a server description is
  displayed, and never renders ``row.description``/``spec.description`` verbatim.

Every test is hermetic: the document is built from an empty configuration, and no server, Engine, agent CLI, browser,
Docker or network is touched.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from agi_maestro import gui_settings

REPO_ROOT = Path(__file__).resolve().parents[1]
UI_ROOT = REPO_ROOT / "src" / "agi_maestro" / "ui"


def _catalog(language: str) -> dict[str, str]:
    return json.loads((UI_ROOT / "i18n" / f"{language}.json").read_text(encoding="utf-8"))


def _document() -> dict[str, Any]:
    """The Settings screen's document, built by the program's own builder from an empty configuration."""
    return gui_settings.settings_document({})


def _setting_description_key(dotted_key: str) -> str:
    """The catalog key of one setting's description, exactly as ``models/settings.js`` builds it."""
    return f"settings.desc.{dotted_key}"


def _field_description_keys(table: str, field: dict[str, Any]) -> list[str]:
    """The catalog keys of one schema field's description, most specific first, as the model builds them."""
    keys = [f"settings.fieldDesc.{table}.{field['name']}"]
    field_type = str(field.get("type") or "").lower()
    if field_type:
        keys.append(f"settings.fieldDesc.{table}.{field_type}")
    return keys


def _settings_and_fields() -> list[tuple[str, str, str]]:
    """``(catalog key, English description, where)`` for every description the document can carry.

    The key is the one the screen resolves: the field's own key when the catalog has it, else the key of its type (the
    ``backends`` schema is generated from the registry, so its description is chosen by type).
    """
    en = _catalog("en")
    rows: list[tuple[str, str, str]] = []
    for group in _document()["groups"]:
        for setting in group.get("settings", []):
            rows.append(
                (
                    _setting_description_key(setting["key"]),
                    setting["description"],
                    f"setting {setting['key']}",
                )
            )
        for schema_name in ("item_schema", "entry_schema"):
            for field in group.get(schema_name, []):
                keys = _field_description_keys(group["table"], field)
                resolved = next((key for key in keys if key in en), keys[0])
                rows.append((resolved, field["description"], f"[{group['table']}] field {field['name']}"))
    return rows


def test_every_setting_and_field_description_has_a_catalog_key() -> None:
    """No description the document can carry is missing from either catalog, and the English one is the Python text."""
    en = _catalog("en")
    tr = _catalog("tr")
    document = _document()

    settings = [one for group in document["groups"] for one in group.get("settings", [])]
    fields = [
        (group["table"], field)
        for group in document["groups"]
        for schema_name in ("item_schema", "entry_schema")
        for field in group.get(schema_name, [])
    ]
    # 45 settings before ADR 0025 §2 added the three `[limits]` time limits of the audit pass, the verification
    # and the repair attempt, ADR 0025 §5-§6 added `upkeep.enabled` and `update.mode`, and ADR 0026 §8 added
    # `tray.enabled`.
    assert len(settings) == 51, f"the document carries {len(settings)} settings, not 51"
    assert len(fields) == 37, f"the document carries {len(fields)} schema fields, not 37"

    missing_en: list[str] = []
    missing_tr: list[str] = []
    drifted: list[str] = []
    untranslated: list[str] = []
    for key, description, where in _settings_and_fields():
        if key not in en:
            missing_en.append(f"{key} ({where})")
            continue
        if key not in tr:
            missing_tr.append(f"{key} ({where})")
            continue
        if en[key] != description:
            drifted.append(f"{key}: en.json says {en[key]!r}, the document says {description!r}")
        if not tr[key].strip():
            untranslated.append(f"{key} is empty")
        elif tr[key] == en[key]:
            untranslated.append(f"{key} is the English sentence again")

    assert not missing_en, f"en.json is missing {missing_en}"
    assert not missing_tr, f"tr.json is missing {missing_tr}"
    assert not drifted, f"the English entry is not the Python string: {drifted}"
    assert not untranslated, f"the Turkish entry is not a translation: {untranslated}"


def test_the_two_catalogs_carry_the_same_description_keys() -> None:
    """A key in one catalog and not the other is an English sentence in the Turkish GUI."""
    en = _catalog("en")
    tr = _catalog("tr")
    described = {key for key, _description, _where in _settings_and_fields()}

    assert set(en) == set(tr), (
        f"catalog key mismatch: tr-only={sorted(set(tr) - set(en))}, en-only={sorted(set(en) - set(tr))}"
    )
    assert described <= set(en), f"missing from en.json: {sorted(described - set(en))}"
    assert described <= set(tr), f"missing from tr.json: {sorted(described - set(tr))}"


def test_the_screen_resolves_both_descriptions_through_the_catalogs() -> None:
    """``screens/settings.js`` shows the catalog's sentence, and the server's only when there is no key."""
    source = (UI_ROOT / "screens" / "settings.js").read_text(encoding="utf-8")

    for required in (
        "settingDescriptionCatalogKey",
        "fieldDescriptionCatalogKeys",
        "function settingDescription(row)",
        "function fieldDescription(table, spec)",
        "const catalogKey = settingDescriptionCatalogKey(row.key);",
        "for (const catalogKey of fieldDescriptionCatalogKeys(table, spec)) {",
        "return row.description || \"\";",
        "return (spec && spec.description) || \"\";",
    ):
        assert required in source, f"screens/settings.js is missing '{required}'"

    # Every place a server description is displayed goes through the helpers: the table row, the inline editor's help
    # text, and the six controls of a schema form.
    assert "desc.textContent = descriptionText;" in source
    assert "helpParts.push(descriptionText);" in source
    assert source.count("help: fieldDescription(table, spec)") == 5
    assert "fieldDescription(table, spec)," in source
    # The schema form is told which table it belongs to, or the field key cannot be built.
    assert "table: fullGroup.table," in source
    assert "table: group.table," in source
    assert "function renderSchemaForm(schemaFields, initialValue, { idPrefix, onChange, table } = {})" in source

    # No display site still renders the server's sentence verbatim.
    for forbidden in (
        "help: spec.description",
        "spec.description || \"\"",
        "desc.textContent = row.description;",
        "helpParts.push(row.description);",
    ):
        assert forbidden not in source, f"screens/settings.js still renders '{forbidden}'"


def test_the_model_builds_the_keys_the_catalogs_hold() -> None:
    """``models/settings.js`` names the two key shapes, and the type fallback covers a generated schema."""
    source = (UI_ROOT / "models" / "settings.js").read_text(encoding="utf-8")

    assert "export function settingDescriptionCatalogKey(dottedKey) {" in source
    assert "return `settings.desc.${dottedKey}`;" in source
    assert "export function fieldDescriptionCatalogKeys(table, spec) {" in source
    assert "const keys = [`settings.fieldDesc.${tableId}.${name}`];" in source
    assert "keys.push(`settings.fieldDesc.${tableId}.${type}`);" in source

    # The `backends` schema is generated from the registry, so its description is chosen by type: the two keys the
    # document's three fields resolve to are the ones the catalogs hold.
    en = _catalog("en")
    backends = next(one for one in _document()["groups"] if one["table"] == "backends")
    resolved = {
        next(key for key in _field_description_keys("backends", field) if key in en)
        for field in backends["entry_schema"]
    }
    assert resolved == {"settings.fieldDesc.backends.integer", "settings.fieldDesc.backends.number"}
