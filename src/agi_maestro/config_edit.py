"""One key, or one whole table, of config.toml, changed without touching anything else (ADR 0019 §2.3).

The Settings screen may change the settings of :mod:`agi_maestro.gui_settings` and nothing else, and the program
has no TOML writer: the standard library reads TOML only, and a new dependency is not worth one key. This module
is the writer. :func:`set_key` replaces the key's own value — a list written across several lines, an inline table
or a triple-quoted string included, the ``[policy.deny_families]`` sub-table when the key is written as one, and
the dotted lines a table holds under it (``deny_families.claude = [...]`` inside ``[policy]``, which is that same
key written another way) — or inserts the key in its table, or appends the table when the file has none;
:func:`set_table` replaces one whole
table family — an array of tables (``[[rubrics]]``) or a family of dotted tables (``[profiles.<name>]``,
``[budget.<kind>.<pool>]``) — and nothing else.
:func:`set_sub_table` and :func:`remove_table` write or remove one nested table of a family
(``[embeddings.remote]``) and leave its siblings alone. All of them keep every other line — comments included —
exactly as it was, and the file's own line endings and its permissions survive the rewrite.

Nothing is written until the new text has been read back with :func:`agi_maestro.paths.load_config` and compared with
the file it came from: only the one key may differ, and the program's own loader for that table must accept the result
(the read-back check of :func:`agi_maestro.advisor_settings.write_advisor_table`, applied to one key). A file the
program cannot read is never written, and neither is a rewrite that would change another key. The write itself is
atomic: a temporary file next to the target, then ``os.replace``.

A key written as a dotted key at the top level (``engine.max_jobs = 3``) is the same key in the same table, and it is
replaced in place rather than duplicated. The same goes one level down (``engine.slots.max_jobs = 3``, or such a line
inside ``[engine]``): every line of the key is that one key, so they are all replaced together or removed together.
"""

from __future__ import annotations

import copy
import json
import os
import re
import stat
import tempfile
from pathlib import Path
from typing import Any, Callable, Mapping

from agi_maestro import paths


class ConfigEditError(ValueError):
    """The key cannot be changed: the file cannot be read, or the new text would not read back as asked."""


def set_key(
    section: str,
    name: str,
    value: Any,
    *,
    path: Path | None = None,
    validate: Callable[[Mapping[str, Any]], Any] | None = None,
) -> Path:
    """Write ``value`` as ``[section] name`` in config.toml, keeping every other line and comment.

    ``path`` is the file to change; without it the program's own ``config.toml`` is used. ``validate`` is the
    program's own loader for that table: it takes the parsed new text and raises when the program would refuse it, and
    the file is then left exactly as it was. The answer is the path that was written.
    """
    target = Path(path) if path is not None else paths.config_path()
    original = _read_text(target)
    before = _load(target)
    expected = _expected(before, section, name, value, removed=False)
    newline = "\r\n" if "\r\n" in original else "\n"
    updated = _replace_key(original, section, name, value, newline=newline)
    _write_checked(target, updated, expected=expected, validate=validate)
    return target


def reset_key(
    section: str,
    name: str,
    *,
    path: Path | None = None,
    validate: Callable[[Mapping[str, Any]], Any] | None = None,
) -> Path:
    """Remove ``[section] name`` from config.toml so the built-in default applies again.

    A key the file does not set is already the default: nothing is written and the file is not created. The table's
    header and every other line stay, so a comment that introduces the table survives the reset.
    """
    target = Path(path) if path is not None else paths.config_path()
    original = _read_text(target)
    if not original:
        return target
    before = _load(target)
    node = before.get(section)
    if not isinstance(node, Mapping) or name not in node:
        return target
    expected = _expected(before, section, name, None, removed=True)
    updated = _remove_key(original, section, name)
    _write_checked(target, updated, expected=expected, validate=validate)
    return target


# --- reading and writing ---------------------------------------------------------------------------------------------

def _read_text(path: Path) -> str:
    """The file's text, or ``""`` when it does not exist. An unreadable file is an error, never an empty file.

    The bytes are decoded as they are, so the file's own line endings survive the rewrite.
    """
    try:
        raw = path.read_bytes()
    except FileNotFoundError:
        return ""
    except OSError as exc:
        raise ConfigEditError(f"{path}: {exc}") from exc
    return raw.decode("utf-8-sig")


def _load(path: Path) -> dict[str, Any]:
    """The file as the program reads it, or a :class:`ConfigEditError` when it cannot be read at all."""
    try:
        return paths.load_config(path)
    except paths.ConfigError as exc:
        raise ConfigEditError(str(exc)) from exc


def _expected(
    before: Mapping[str, Any], section: str, name: str, value: Any, *, removed: bool
) -> dict[str, Any]:
    """The parsed file as it must read back: the same document with only this one key set (or removed)."""
    expected = copy.deepcopy(dict(before))
    node = expected.get(section)
    if node is None:
        node = {}
        expected[section] = node
    if not isinstance(node, dict):
        raise ConfigEditError(f"[{section}] is not a table in config.toml; it cannot hold {name}.")
    if removed:
        node.pop(name, None)
    else:
        node[name] = value
    return expected


def _comparable(document: Mapping[str, Any]) -> dict[str, Any]:
    """A parsed configuration without its empty tables.

    A reset that removes a table's last key leaves the header behind, and a reset that removes a dotted key leaves
    nothing at all: both read back as "the key is gone", so an empty table is not a change to compare.
    """
    return {
        str(key): (_comparable(value) if isinstance(value, Mapping) else value)
        for key, value in document.items()
        if not (isinstance(value, Mapping) and not value)
    }


def _toml_value(value: Any) -> str:
    """One value as TOML: a boolean, a number, a string, a list of them, or an inline table."""
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return str(value)
    if isinstance(value, float):
        return repr(value)
    if isinstance(value, str):
        # A JSON string literal is a TOML basic string for every character a setting may hold: the escapes JSON emits
        # (`\"`, `\\`, `\n`, `\t`, `\r`, `\uXXXX`) are the ones TOML defines.
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, Mapping):
        # An inline table is how a nested table of one entry is written: a benchmark's `budget`, a flow's `steps`.
        return "{" + ", ".join(
            f"{_toml_key(str(key))} = {_toml_value(item)}" for key, item in value.items()
        ) + "}"
    if isinstance(value, (list, tuple)):
        return "[" + ", ".join(_toml_value(item) for item in value) + "]"
    raise ConfigEditError(f"{value!r} cannot be written to config.toml.")


def _is_key_line(stripped: str, name: str) -> bool:
    """Whether a stripped line sets ``name`` (``name = ...``), and not a key that merely starts with it."""
    if not stripped.startswith(name):
        return False
    return stripped[len(name):].lstrip().startswith("=")


def _is_key_below(stripped: str, name: str) -> bool:
    """Whether a stripped line sets a dotted key *below* ``name`` (``deny_families.claude = [...]``).

    TOML reads that line as ``name.claude``, so the line belongs to ``name`` and not to a key of its own: written
    inside ``[policy]`` it sets the same ``policy.deny_families`` a ``[policy.deny_families]`` header would.
    """
    if not stripped.startswith(name):
        return False
    rest = stripped[len(name):].lstrip()
    return rest.startswith(".") and "=" in rest


def _is_header(stripped: str, section: str) -> bool:
    """Whether a stripped line is the ``[section]`` header (a trailing comment is allowed, a sub-table is not)."""
    if stripped.startswith("[["):
        return False
    close = stripped.find("]")
    if close < 0:
        return False
    return stripped[1:close].strip() == section


def _advance_toml_state(line: str, state: tuple[str | None, int]) -> tuple[str | None, int]:
    """Track multi-line string and bracket/brace nesting across one TOML line.

    Returns ``(in_multiline, bracket_depth)`` at the end of ``line``. Comments and single-line strings are skipped so
    brackets or quotes inside them never affect the nesting state.
    """
    in_multiline, depth = state
    i = 0
    length = len(line)
    while i < length:
        if in_multiline == '"""':
            if line[i] == "\\" and i + 1 < length:
                i += 2
                continue
            if line[i : i + 3] == '"""':
                while i + 3 < length and line[i + 3] == '"':
                    i += 1
                in_multiline = None
                i += 3
                continue
            i += 1
            continue
        if in_multiline == "'''":
            if line[i : i + 3] == "'''":
                while i + 3 < length and line[i + 3] == "'":
                    i += 1
                in_multiline = None
                i += 3
                continue
            i += 1
            continue
        char = line[i]
        if char == "#":
            break
        if line[i : i + 3] in ('"""', "'''"):
            in_multiline = line[i : i + 3]
            i += 3
            continue
        if char == '"':
            i += 1
            while i < length:
                if line[i] == "\\" and i + 1 < length:
                    i += 2
                    continue
                if line[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if char == "'":
            i += 1
            while i < length:
                if line[i] == "'":
                    i += 1
                    break
                i += 1
            continue
        if char in "[{":
            depth += 1
        elif char in "]}":
            depth = max(0, depth - 1)
        i += 1
    return in_multiline, depth


def _rhs_after_equals(line: str) -> str:
    """Return the portion of a TOML key-value line after the first unquoted ``=``."""
    i = 0
    length = len(line)
    while i < length:
        char = line[i]
        if char == '"':
            i += 1
            while i < length:
                if line[i] == "\\" and i + 1 < length:
                    i += 2
                    continue
                if line[i] == '"':
                    i += 1
                    break
                i += 1
            continue
        if char == "'":
            i += 1
            while i < length:
                if line[i] == "'":
                    i += 1
                    break
                i += 1
            continue
        if char == "=":
            return line[i + 1 :]
        i += 1
    return ""


def _value_span(lines: list[str], start_index: int, limit: int) -> int:
    """Return the exclusive end line index of the key-value assignment starting at ``start_index``.

    Single-line values return ``start_index + 1``. Multi-line arrays, inline tables, and triple-quoted strings span
    until all opened delimiters and brackets are closed.
    """
    state = _advance_toml_state(_rhs_after_equals(lines[start_index]), (None, 0))
    index = start_index
    while state != (None, 0) and index + 1 < limit:
        index += 1
        state = _advance_toml_state(lines[index], state)
    return index + 1


def _table_span(lines: list[str], section: str) -> tuple[int, int] | None:
    """The line range of ``[section]``: its header through the line before the next table's comment block.

    A line inside a multi-line string or bracketed value is not a table header, so a prompt, nested array, or comment
    that holds one is left alone. The comments and blank lines directly above the next header introduce that table,
    not this one, so they stay with it. The read-back check in :func:`_write_checked` is what makes a wrong guess
    harmless: it refuses to write.
    """
    start: int | None = None
    state: tuple[str | None, int] = (None, 0)
    for index, line in enumerate(lines):
        if state != (None, 0):
            state = _advance_toml_state(line, state)
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("["):
            if start is not None:
                return start, _table_end(lines, index)
            if _is_header(stripped, section):
                start = index
            continue
        state = _advance_toml_state(line, state)
    if start is None:
        return None
    return start, len(lines)


def _table_end(lines: list[str], header_index: int) -> int:
    """The end of a table: the line before the comments and blank lines that introduce the next table."""
    end = header_index
    while end > 0:
        previous = lines[end - 1].strip()
        if previous and not previous.startswith("#"):
            break
        end -= 1
    return end


def _last_key_line(lines: list[str], begin: int, end: int) -> int:
    """The index of a table's last key line, or the header's index when the table holds none."""
    last = begin - 1
    for index in range(begin, end):
        stripped = lines[index].strip()
        if stripped and not stripped.startswith("#"):
            last = index
    return last


def _subtable_ranges(lines: list[str], section: str, name: str) -> list[tuple[int, int]]:
    """The line ranges of ``[section.name]`` and any nested ``[section.name.*]`` subtables."""
    headers = _headers(lines)
    prefix = (str(section), str(name))
    ranges: list[tuple[int, int]] = []
    for position, (index, is_array, path) in enumerate(headers):
        if is_array or path[:2] != prefix:
            continue
        following = headers[position + 1][0] if position + 1 < len(headers) else len(lines)
        end = _table_end(lines, following) if following < len(lines) else len(lines)
        if ranges and _only_comments(lines, ranges[-1][1], index):
            ranges[-1] = (ranges[-1][0], end)
            continue
        ranges.append((index, end))
    return ranges


def _replace_key(text: str, section: str, name: str, value: Any, *, newline: str) -> str:
    """``text`` with ``[section] name`` set to ``value``, or the key and its table appended."""
    lines = text.splitlines(keepends=True)
    sub_ranges = _subtable_ranges(lines, section, name)
    if sub_ranges:
        if isinstance(value, Mapping):
            header = ".".join(_toml_key(segment) for segment in (str(section), str(name)))
            entry_lines = _entry_lines(value)
            block = newline.join([f"[{header}]", *entry_lines]) + newline
            out: list[str] = []
            cursor = 0
            replaced = False
            for begin, end in sub_ranges:
                out.extend(lines[cursor:begin])
                if not replaced:
                    out.append(block)
                    replaced = True
                cursor = end
            out.extend(lines[cursor:])
            return "".join(out)
        # Replacing a sub-table with a non-mapping value: drop the sub-tables first, then write the key below.
        for begin, end in reversed(sub_ranges):
            del lines[begin:end]
        text = "".join(lines)
        lines = text.splitlines(keepends=True)

    line_text = f"{name} = {_toml_value(value)}{newline}"
    span = _table_span(lines, section)
    if span is not None:
        start, end = span
        index = start + 1
        below: list[tuple[int, int]] = []
        while index < end:
            stripped = lines[index].strip()
            if not stripped or stripped.startswith("#"):
                index += 1
                continue
            val_end = _value_span(lines, index, end)
            if _is_key_line(stripped, name):
                lines[index:val_end] = [line_text]
                return "".join(lines)
            if _is_key_below(stripped, name):
                below.append((index, val_end))
            index = val_end
        if below:
            # Every line of a dotted key under this one is part of this key: they all go, and the one key line takes
            # the first of their places (a set replaces the whole value, it never merges into it).
            first = below[0][0]
            for begin, stop in reversed(below):
                del lines[begin:stop]
            lines.insert(first, line_text)
            return "".join(lines)
        # The table exists without the key: insert it after the table's last key line, which must end its line.
        after = _last_key_line(lines, start + 1, end)
        if 0 <= after < len(lines) and not lines[after].endswith(("\n", "\r")):
            lines[after] += newline
        lines.insert(after + 1, line_text)
        return "".join(lines)
    # A dotted key at the top level (`engine.max_jobs = 3`) is the same key in the same table.
    dotted = f"{section}.{name}"
    index = 0
    below_top: list[tuple[int, int]] = []
    while index < len(lines):
        stripped = lines[index].strip()
        if not stripped or stripped.startswith("#"):
            index += 1
            continue
        if stripped.startswith("["):
            break
        val_end = _value_span(lines, index, len(lines))
        if _is_key_line(stripped, dotted):
            # The key stays dotted where it was written, so it stays in the same table.
            lines[index:val_end] = [f"{dotted} = {_toml_value(value)}{newline}"]
            return "".join(lines)
        if _is_key_below(stripped, dotted):
            below_top.append((index, val_end))
        index = val_end
    if below_top:
        first = below_top[0][0]
        for begin, stop in reversed(below_top):
            del lines[begin:stop]
        lines.insert(first, f"{dotted} = {_toml_value(value)}{newline}")
        return "".join(lines)
    body = text
    if body and not body.endswith(("\n", "\r")):
        body += newline
    if body.strip():
        body += newline
    return body + f"[{section}]{newline}" + line_text


def _remove_key(text: str, section: str, name: str) -> str:
    """``text`` without ``[section] name``; the table's header and every other line stay."""
    lines = text.splitlines(keepends=True)
    sub_ranges = _subtable_ranges(lines, section, name)
    if sub_ranges:
        for begin, end in reversed(sub_ranges):
            del lines[begin:end]
        return "".join(lines)
    span = _table_span(lines, section)
    if span is not None:
        start, end = span
        below: list[tuple[int, int]] = []
        index = start + 1
        while index < end:
            stripped = lines[index].strip()
            if not stripped or stripped.startswith("#"):
                index += 1
                continue
            val_end = _value_span(lines, index, end)
            if _is_key_line(stripped, name):
                del lines[index:val_end]
                return "".join(lines)
            if _is_key_below(stripped, name):
                below.append((index, val_end))
            index = val_end
        if below:
            # A dotted key under this one is part of it, so a reset removes every line of it, not one.
            for begin, stop in reversed(below):
                del lines[begin:stop]
            return "".join(lines)
        return text
    dotted = f"{section}.{name}"
    below_top: list[tuple[int, int]] = []
    index = 0
    while index < len(lines):
        stripped = lines[index].strip()
        if not stripped or stripped.startswith("#"):
            index += 1
            continue
        if stripped.startswith("["):
            break
        val_end = _value_span(lines, index, len(lines))
        if _is_key_line(stripped, dotted):
            del lines[index:val_end]
            return "".join(lines)
        if _is_key_below(stripped, dotted):
            below_top.append((index, val_end))
        index = val_end
    if below_top:
        for begin, stop in reversed(below_top):
            del lines[begin:stop]
        return "".join(lines)
    return text


def _keep_mode(target: Path, tmp: Path) -> None:
    """Give the temporary file the target's permissions, so the replace keeps them.

    On Windows ``os.chmod`` only toggles the read-only bit, which is the whole of what a file's mode means there.
    """
    try:
        mode = stat.S_IMODE(target.stat().st_mode)
    except OSError:
        return
    try:
        os.chmod(tmp, mode)
    except OSError:
        return


def _write_checked(
    target: Path,
    text: str,
    *,
    expected: Mapping[str, Any],
    validate: Callable[[Mapping[str, Any]], Any] | None,
) -> None:
    """Write ``text`` to a temporary file, read it back, compare, and only then replace ``target``."""
    target.parent.mkdir(parents=True, exist_ok=True)
    handle, tmp_name = tempfile.mkstemp(prefix=".config-", suffix=".toml", dir=str(target.parent))
    tmp = Path(tmp_name)
    try:
        with os.fdopen(handle, "w", encoding="utf-8", newline="") as stream:
            stream.write(text)
            stream.flush()
            os.fsync(stream.fileno())
        after = _load(tmp)  # exactly what the program will read
        if _comparable(after) != _comparable(expected):
            raise ConfigEditError(
                f"the new config.toml did not read back as written ({after!r} != {dict(expected)!r}); "
                "the file was not changed."
            )
        if validate is not None:
            try:
                validate(after)
            except (ValueError, RuntimeError) as exc:
                raise ConfigEditError(
                    f"the program would refuse the new config.toml: {exc}; the file was not changed."
                ) from exc
        _keep_mode(target, tmp)
        os.replace(tmp, target)
    except BaseException:
        tmp.unlink(missing_ok=True)
        raise


# --- one whole table -------------------------------------------------------------------------------------------------
#
# A list-shaped table is one key of the Settings screen (ADR 0019 §2.3): `[[rubrics]]`, `[[benchmarks]]` and
# `[[ui_flows]]` are arrays of tables, and `[profiles.<name>]`, `[backends.<name>]`, `[budget.<kind>.<pool>]` and
# `[quota.reserve.<pool>]` are families of dotted tables. `set_table` replaces one family and nothing else, with the
# same read-back check `set_key` runs.

# A key TOML may write without quotes: everything else (a pool name with a space) is a basic string.
_BARE_KEY = re.compile(r"^[A-Za-z0-9_-]+$")


def set_table(
    section: str,
    value: Any,
    *,
    path: Path | None = None,
    validate: Callable[[Mapping[str, Any]], Any] | None = None,
    entry_path: Callable[[str], tuple[str, ...]] | None = None,
) -> Path:
    """Replace one whole table family of config.toml, keeping every other line and comment.

    ``value`` is the table as the Settings screen shows it: a list of items for an array of tables (``[[rubrics]]``),
    or a mapping of entry name to entry for a family of dotted tables (``[profiles.<name>]``). ``entry_path`` turns
    one entry's name into the key path of its header, for a family whose entries are nested
    (``[budget.<kind>.<pool>]``); without it an entry's name is one segment. An empty value removes the family.

    ``path`` is the file to change; without it the program's own ``config.toml`` is used. ``validate`` is the
    program's own loader for that table: it takes the parsed new text and raises when the program would refuse it, and
    the file is then left exactly as it was. The answer is the path that was written.
    """
    target = Path(path) if path is not None else paths.config_path()
    original = _read_text(target)
    before = _load(target)
    expected = _expected_table(before, section, _nested_table(section, value, entry_path))
    newline = "\r\n" if "\r\n" in original else "\n"
    updated = _replace_table(original, section, value, newline=newline, entry_path=entry_path)
    _write_checked(target, updated, expected=expected, validate=validate)
    return target


def remove_table(
    section: str,
    entry: str,
    *,
    path: Path | None = None,
    validate: Callable[[Mapping[str, Any]], Any] | None = None,
) -> Path:
    """Remove one nested table of a family (``[section.entry]``), keeping every sibling key and table.

    ``set_table(section, {})`` removes the whole family, which is wrong when the family holds more than the one table
    being removed: a sibling key or subtable under ``[section]`` would go with it. This removes the one header's own
    lines and nothing else, with the same read-back check :func:`set_table` runs. A table the file does not have is
    already gone: nothing is written and the file is not created.
    """
    target = Path(path) if path is not None else paths.config_path()
    original = _read_text(target)
    if not original:
        return target
    before = _load(target)
    node = before.get(section)
    if not isinstance(node, Mapping) or entry not in node:
        return target
    expected = copy.deepcopy(dict(before))
    table = expected.get(section)
    if isinstance(table, dict):
        table.pop(entry, None)
    updated = _remove_table(original, section, entry)
    _write_checked(target, updated, expected=expected, validate=validate)
    return target


def set_sub_table(
    section: str,
    entry: str,
    value: Mapping[str, Any],
    *,
    path: Path | None = None,
    validate: Callable[[Mapping[str, Any]], Any] | None = None,
) -> Path:
    """Write one nested table of a family (``[section.entry]``), keeping every sibling key and table.

    ``set_table(section, {entry: value})`` replaces the whole family, which is wrong when the family holds more than
    the one table being written: a sibling key or subtable under ``[section]`` would go with it. This replaces the one
    header's own lines and nothing else, with the same read-back check :func:`set_table` runs, and appends the table
    when the file has none. ``value`` is the table's keys, in the order they are written.
    """
    target = Path(path) if path is not None else paths.config_path()
    original = _read_text(target)
    before = _load(target)
    expected = copy.deepcopy(dict(before))
    node = expected.get(section)
    if node is None:
        node = {}
        expected[str(section)] = node
    if not isinstance(node, dict):
        raise ConfigEditError(f"[{section}] is not a table in config.toml; it cannot hold {entry}.")
    node[str(entry)] = copy.deepcopy(dict(value))
    newline = "\r\n" if "\r\n" in original else "\n"
    updated = _replace_sub_table(original, section, entry, value, newline=newline)
    _write_checked(target, updated, expected=expected, validate=validate)
    return target


def _remove_table(text: str, section: str, entry: str) -> str:
    """``text`` without the ``[section.entry]`` header and its keys; every other line stays."""
    lines = text.splitlines(keepends=True)
    headers = _headers(lines)
    for position, (index, is_array, path) in enumerate(headers):
        if is_array or path != (str(section), str(entry)):
            continue
        following = headers[position + 1][0] if position + 1 < len(headers) else len(lines)
        end = _table_end(lines, following) if following < len(lines) else len(lines)
        del lines[index:end]
        return "".join(lines)
    return text


def _replace_sub_table(
    text: str, section: str, entry: str, value: Mapping[str, Any], *, newline: str
) -> str:
    """``text`` with the ``[section.entry]`` header and its keys replaced; every other line stays.

    The table's own lines are the header through the line before the comments and blank lines that introduce the next
    table, exactly as :func:`_remove_table` reads them, so a sibling table's comment block stays with it. A table the
    file does not have is appended.
    """
    lines = text.splitlines(keepends=True)
    headers = _headers(lines)
    header = ".".join(_toml_key(segment) for segment in (str(section), str(entry)))
    block = newline.join([f"[{header}]", *_entry_lines(value)]) + newline
    for position, (index, is_array, path) in enumerate(headers):
        if is_array or path != (str(section), str(entry)):
            continue
        following = headers[position + 1][0] if position + 1 < len(headers) else len(lines)
        end = _table_end(lines, following) if following < len(lines) else len(lines)
        return "".join(lines[:index]) + block + "".join(lines[end:])
    body = text
    if body and not body.endswith(("\n", "\r")):
        body += newline
    if body.strip():
        body += newline
    return body + block


def _nested_table(
    section: str, value: Any, entry_path: Callable[[str], tuple[str, ...]] | None
) -> Any:
    """The file's shape of a table: a list as it is, a map's flat entries nested under their key paths."""
    if isinstance(value, (list, tuple)):
        return list(value)
    if not isinstance(value, Mapping):
        raise ConfigEditError(f"[{section}] must be a list of tables or a table of entries, not {value!r}.")
    nested: dict[str, Any] = {}
    for name, entry in value.items():
        path = entry_path(str(name)) if entry_path is not None else (str(name),)
        node = nested
        for segment in path[:-1]:
            child = node.setdefault(segment, {})
            if not isinstance(child, dict):
                raise ConfigEditError(f"[{section}.{segment}] is not a table in config.toml.")
            node = child
        node[path[-1]] = entry
    return nested


def _expected_table(before: Mapping[str, Any], section: str, value: Any) -> dict[str, Any]:
    """The parsed file as it must read back: the same document with only this one table replaced (or removed)."""
    expected = copy.deepcopy(dict(before))
    if value:
        expected[str(section)] = copy.deepcopy(value)
    else:
        expected.pop(str(section), None)
    return expected


def _toml_key(segment: str) -> str:
    """One key as TOML: bare when it can be, a basic string otherwise (a pool name has spaces)."""
    text = str(segment)
    return text if _BARE_KEY.match(text) else json.dumps(text, ensure_ascii=False)


def _key_path(text: str) -> tuple[str, ...]:
    """A dotted key as its segments, with a quoted segment kept whole (``budget.audit."Gemini Models"``)."""
    segments: list[str] = []
    current: list[str] = []
    quote: str | None = None
    for char in text:
        if quote is not None:
            if char == quote:
                quote = None
            else:
                current.append(char)
            continue
        if char in ('"', "'"):
            quote = char
            continue
        if char == ".":
            segments.append("".join(current).strip())
            current = []
            continue
        current.append(char)
    segments.append("".join(current).strip())
    return tuple(segment for segment in segments if segment)


def _header_path(stripped: str) -> tuple[bool, tuple[str, ...]] | None:
    """A table header's key path and whether it is an array of tables, or ``None`` when the line is not a header."""
    if not stripped.startswith("["):
        return None
    array = stripped.startswith("[[")
    close = stripped.find("]]" if array else "]")
    if close < 0:
        return None
    inner = stripped[2:close] if array else stripped[1:close]
    path = _key_path(inner)
    return (array, path) if path else None


def _headers(lines: list[str]) -> list[tuple[int, bool, tuple[str, ...]]]:
    """Every table header of the file, in order, with its line index, its shape and its key path.

    A line inside a multi-line string or bracketed value is not a table header, so a prompt, nested array, or comment
    that holds one is left alone.
    """
    found: list[tuple[int, bool, tuple[str, ...]]] = []
    state: tuple[str | None, int] = (None, 0)
    for index, line in enumerate(lines):
        if state != (None, 0):
            state = _advance_toml_state(line, state)
            continue
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        if stripped.startswith("["):
            parsed = _header_path(stripped)
            if parsed is not None:
                found.append((index, parsed[0], parsed[1]))
            continue
        state = _advance_toml_state(line, state)
    return found


def _only_comments(lines: list[str], begin: int, end: int) -> bool:
    """Whether every line of a range is blank or a comment: the gap between two members of one family."""
    return all(not lines[index].strip() or lines[index].strip().startswith("#") for index in range(begin, end))


def _family_ranges(lines: list[str], section: str, *, array: bool) -> list[tuple[int, int]]:
    """The line ranges of one table family: every header whose key path starts with the section's.

    Two members of one family with only comments and blank lines between them are one range, so the comments that
    introduce the second member go with the family instead of being left behind.
    """
    headers = _headers(lines)
    ranges: list[tuple[int, int]] = []
    for position, (index, is_array, path) in enumerate(headers):
        if is_array != array or path[:1] != (str(section),):
            continue
        following = headers[position + 1][0] if position + 1 < len(headers) else len(lines)
        end = _table_end(lines, following) if following < len(lines) else len(lines)
        if ranges and _only_comments(lines, ranges[-1][1], index):
            ranges[-1] = (ranges[-1][0], end)
            continue
        ranges.append((index, end))
    return ranges


def _entry_lines(entry: Any) -> list[str]:
    """One table's own key lines, in the order the entry holds them."""
    if not isinstance(entry, Mapping):
        raise ConfigEditError(f"{entry!r} is not a table; a table of config.toml holds keys.")
    return [f"{_toml_key(str(key))} = {_toml_value(item)}" for key, item in entry.items()]


def _table_text(
    section: str,
    value: Any,
    *,
    newline: str,
    entry_path: Callable[[str], tuple[str, ...]] | None,
) -> str:
    """One whole table family as TOML: one header per item or entry, and its keys under it."""
    blocks: list[str] = []
    if isinstance(value, (list, tuple)):
        for item in value:
            blocks.append(newline.join([f"[[{section}]]", *_entry_lines(item)]) + newline)
        return newline.join(blocks)
    if not isinstance(value, Mapping):
        raise ConfigEditError(f"[{section}] must be a list of tables or a table of entries, not {value!r}.")
    for name, entry in value.items():
        path = entry_path(str(name)) if entry_path is not None else (str(name),)
        header = ".".join(_toml_key(segment) for segment in (str(section), *path))
        blocks.append(newline.join([f"[{header}]", *_entry_lines(entry)]) + newline)
    return newline.join(blocks)


def _replace_table(
    text: str,
    section: str,
    value: Any,
    *,
    newline: str,
    entry_path: Callable[[str], tuple[str, ...]] | None,
) -> str:
    """``text`` with its ``[section]`` family replaced, or the family appended when the file has none."""
    lines = text.splitlines(keepends=True)
    ranges = _family_ranges(lines, section, array=isinstance(value, (list, tuple)))
    block = _table_text(section, value, newline=newline, entry_path=entry_path)
    if not ranges:
        if not block:
            return text
        body = text
        if body and not body.endswith(("\n", "\r")):
            body += newline
        if body.strip():
            body += newline
        return body + block
    out: list[str] = []
    cursor = 0
    inserted = False
    for begin, end in ranges:
        out.extend(lines[cursor:begin])
        if not inserted:
            if block:
                out.append(block)
            inserted = True
        cursor = end
    out.extend(lines[cursor:])
    return "".join(out)
