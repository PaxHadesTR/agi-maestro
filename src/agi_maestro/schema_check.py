"""Small JSON-schema validator for the subset used by AGI Maestro schemas.

Supported keywords: ``type`` (``object``, ``array``, ``string``, ``integer``,
``number``, ``boolean``, ``null``, or a list of those), ``properties``,
``required``, ``additionalProperties`` (bool), ``items``, ``enum``,
``minItems``, ``maxItems``, ``minLength``, and ``nullable`` (OpenAPI style: ``true`` also allows null; the
schemas sent to agents turn it into a type union, see ``structured_delivery``). Unknown keywords are ignored.
"""

from __future__ import annotations

from collections.abc import Mapping
from typing import Any

_KNOWN_TYPES = frozenset({"object", "array", "string", "integer", "number", "boolean", "null"})


def _matches_type(type_name: str, value: Any) -> bool:
    if type_name == "object":
        return isinstance(value, Mapping)
    if type_name == "array":
        return isinstance(value, list)
    if type_name == "string":
        return isinstance(value, str)
    if type_name == "integer":
        return isinstance(value, int) and not isinstance(value, bool)
    if type_name == "number":
        return isinstance(value, (int, float)) and not isinstance(value, bool)
    if type_name == "boolean":
        return isinstance(value, bool)
    if type_name == "null":
        return value is None
    return False


def _json_equal(left: Any, right: Any) -> bool:
    """JSON-aware equality so ``True`` never equals ``1`` and ``False`` never equals ``0``."""
    if isinstance(left, bool) or isinstance(right, bool):
        return type(left) is type(right) and left == right
    if isinstance(left, Mapping) and isinstance(right, Mapping):
        if len(left) != len(right):
            return False
        for key, val in left.items():
            if key not in right or not _json_equal(val, right[key]):
                return False
        return True
    if isinstance(left, list) and isinstance(right, list):
        return len(left) == len(right) and all(_json_equal(a, b) for a, b in zip(left, right))
    return left == right


def _check_type(expected: Any, value: Any, path: str) -> str | None:
    if isinstance(expected, str):
        if expected not in _KNOWN_TYPES:
            return None
        if not _matches_type(expected, value):
            return f"{path}: expected {expected}"
        return None
    if isinstance(expected, (list, tuple)):
        names = [t for t in expected if isinstance(t, str) and t in _KNOWN_TYPES]
        if not names:
            return None
        if any(_matches_type(t, value) for t in names):
            return None
        if len(names) == 1:
            return f"{path}: expected {names[0]}"
        return f"{path}: expected one of {', '.join(names)}"
    return None


def _validate(schema: Any, value: Any, path: str, out: list[str]) -> None:
    if isinstance(schema, bool):
        if not schema:
            out.append(f"{path}: value disallowed by false schema")
        return
    if not isinstance(schema, Mapping):
        return

    if value is None and schema.get("nullable") is True:
        return

    if "type" in schema:
        type_err = _check_type(schema["type"], value, path)
        if type_err is not None:
            out.append(type_err)
            return

    if "enum" in schema:
        allowed = schema["enum"]
        if isinstance(allowed, (list, tuple)) and not any(_json_equal(value, item) for item in allowed):
            out.append(f"{path}: value {value!r} not in enum {list(allowed)!r}")

    if isinstance(value, Mapping):
        required = schema.get("required")
        if isinstance(required, (list, tuple)):
            for key in required:
                if isinstance(key, str) and key not in value:
                    out.append(f"{path}: missing required property '{key}'")

        properties = schema.get("properties")
        known_props: set[str] = set()
        if isinstance(properties, Mapping):
            known_props = set(properties.keys())
            for prop_name, prop_schema in properties.items():
                if prop_name in value:
                    _validate(prop_schema, value[prop_name], f"{path}.{prop_name}", out)

        if schema.get("additionalProperties") is False:
            for key in value:
                if key not in known_props:
                    out.append(f"{path}.{key}: additional property not allowed")

    elif isinstance(value, list):
        min_items = schema.get("minItems")
        if isinstance(min_items, int) and not isinstance(min_items, bool) and len(value) < min_items:
            out.append(f"{path}: expected at least {min_items} items, got {len(value)}")

        max_items = schema.get("maxItems")
        if isinstance(max_items, int) and not isinstance(max_items, bool) and len(value) > max_items:
            out.append(f"{path}: expected at most {max_items} items, got {len(value)}")

        items_schema = schema.get("items")
        if items_schema is not None:
            for idx, item in enumerate(value):
                _validate(items_schema, item, f"{path}[{idx}]", out)

    elif isinstance(value, str):
        min_length = schema.get("minLength")
        if isinstance(min_length, int) and not isinstance(min_length, bool) and len(value) < min_length:
            out.append(f"{path}: expected string length >= {min_length}, got {len(value)}")


def errors(schema: Mapping[str, Any], value: Any) -> list[str]:
    """Validate ``value`` against ``schema`` and return human-readable error paths."""
    found: list[str] = []
    _validate(schema, value, "$", found)
    return found
