"""A strict reader for the YAML subset a compose file uses (ADR 0017 §1).

The project has no dependencies (``pyproject.toml`` ``dependencies = []``), so there is no YAML library. This module
is a small, strict parser for the subset compose files use, and nothing else. It never evaluates anything: no
anchors, no aliases, no tags, no merge keys, no interpolation, no implicit ``.env``.

What it reads:

- one document, with an optional leading ``---`` line;
- block mappings (``key: value``, plain or quoted keys, duplicate keys refused) and block sequences (``- item``,
  including ``- key: value`` mapping items and nested sequences), nested by indentation;
- scalars: plain, single-quoted (``''`` escape), double-quoted (``\\\\``, ``\\"``, ``\\n``, ``\\t``, ``\\uXXXX``),
  and literal ``|`` / folded ``>`` blocks with optional ``-``/``+`` chomping;
- YAML 1.2 core types for plain scalars: ``null``/``~``/empty is ``None``, ``true``/``false`` are booleans, decimal
  integers and floats are numbers, and everything else is a string. A quoted scalar is always a string;
- flow collections of scalars: a flow sequence (``["python", "app.py"]``, ``[80, 443]``), an empty flow mapping
  (``{}``) and a flat flow mapping of scalars (``{a: 1, b: "x"}``). A nested flow collection is refused, and every
  scalar inside one goes through the same refusals as a block scalar.

What it refuses, with the construct and the 1-based line:

- anchors (``&``), aliases (``*``), tags (``!``), merge keys (``<<``) and complex keys (``? ``). ADR 0017 says
  anchors are bounded; refusing them is the bound, and this reader refuses them outright, inside a flow collection
  too;
- a second document (``---``), a document end marker (``...``) and ``%`` directives;
- a tab in indentation, NUL and the other control characters (newline and tab in content are the only ones allowed;
  a carriage return only as the first half of a CRLF line ending), DEL, the C1 controls, the Unicode line and
  paragraph separators (U+2028, U+2029) and the bidi controls (U+202A-U+202E, U+2066-U+2069). A ``\\uXXXX`` escape is
  checked after it is decoded, so it cannot smuggle one in;
- a plain scalar that continues on the next line: it is ambiguous, so it is refused rather than guessed;
- a mapping value that is another mapping or a sequence entry on the same line (``a: b: c``, ``a: - 1``);
- anything else outside the subset: a block scalar's indentation indicator, an unknown escape, a nested flow
  collection, a port range, and so on.

Bounds: the input is at most :data:`MAX_COMPOSE_BYTES` bytes, nesting is at most :data:`MAX_DEPTH` levels and the
document holds at most :data:`MAX_NODES` nodes.
"""

from __future__ import annotations

import re
from dataclasses import dataclass
from typing import Any

# The input cap of a compose file (ADR 0017 §1): 64 KB.
MAX_COMPOSE_BYTES = 65536
# The nesting cap and the node cap: a document that needs more is not a compose file.
MAX_DEPTH = 32
MAX_NODES = 10_000

_SEQUENCE_ENTRY_RE = re.compile(r"^-(?:[ \t]|$)")
_INT_RE = re.compile(r"^[-+]?[0-9]+$")
_FLOAT_RE = re.compile(r"^[-+]?(?:[0-9]+\.[0-9]*|\.[0-9]+|[0-9]+)(?:[eE][-+]?[0-9]+)?$")

# The plain scalars YAML 1.2's core schema reads as null and as booleans.
_NULL_WORDS = frozenset({"~", "null", "Null", "NULL"})
_TRUE_WORDS = frozenset({"true", "True", "TRUE"})
_FALSE_WORDS = frozenset({"false", "False", "FALSE"})
# A plain scalar may not start with one of these: they are reserved indicators.
_RESERVED_STARTS = frozenset({"@", "`", "%"})

# The code points refused anywhere in a document: C0 except newline and tab, DEL, C1, the Unicode line and paragraph
# separators, and the bidi controls. A carriage return is refused separately, unless it is the first half of a CRLF
# line ending. A ``\uXXXX`` escape is checked against the same table, so an escape cannot smuggle one past the
# raw-text check.
_REFUSED_RANGES: tuple[tuple[int, int], ...] = (
    (0x00, 0x08),
    (0x0B, 0x0C),
    (0x0E, 0x1F),
    (0x7F, 0x9F),
    (0x2028, 0x2029),
    (0x202A, 0x202E),
    (0x2066, 0x2069),
)

# The characters that open a quoted scalar only at the start of a token: an apostrophe inside a plain word
# (``don't``) is part of the word, never a quote.
_QUOTE_OPENERS = " \t[{,:"


class YamlSubsetError(ValueError):
    """A document uses a construct outside the supported YAML subset.

    ``message`` names the construct and ``line`` is the 1-based line it was found on; ``str()`` carries both.
    """

    def __init__(self, message: str, line: int) -> None:
        self.message = str(message)
        self.line = int(line)
        super().__init__(f"line {self.line}: {self.message}")


@dataclass(frozen=True)
class _Line:
    """One significant line: its 1-based number, its indentation, its comment-free text and its raw index."""

    number: int
    indent: int
    text: str
    raw_index: int


def parse_yaml(data: bytes) -> Any:
    """Parse one document of the supported subset. Raises :class:`YamlSubsetError` for anything else."""
    if not isinstance(data, (bytes, bytearray)):
        raise YamlSubsetError("the document must be bytes", 1)
    raw = bytes(data)
    if len(raw) > MAX_COMPOSE_BYTES:
        raise YamlSubsetError(
            f"the document is larger than {MAX_COMPOSE_BYTES} bytes", 1
        )
    if raw.startswith(b"\xef\xbb\xbf"):
        raw = raw[3:]
    try:
        text = raw.decode("utf-8")
    except UnicodeDecodeError as exc:
        raise YamlSubsetError("the document is not valid UTF-8", 1) from exc
    _refuse_control_characters(text)
    return _Parser(text).parse()


def _refused_character(code: int) -> bool:
    """Whether a code point is refused anywhere in a document or in a scalar."""
    return any(low <= code <= high for low, high in _REFUSED_RANGES)


def _refuse_control_characters(text: str) -> None:
    """Refuse NUL, the other control characters, the line separators and the bidi controls.

    Newline and tab are the only control characters a document may hold; a carriage return is allowed only as the
    first half of a CRLF line ending. A scalar that needs a newline or a tab gets it from a block scalar or from a
    ``\\n``/``\\t`` escape.
    """
    for index, char in enumerate(text):
        code = ord(char)
        if code == 0x0D and index + 1 < len(text) and text[index + 1] == "\n":
            continue
        if not (code == 0x0D or _refused_character(code)):
            continue
        line = text.count("\n", 0, index) + 1
        raise YamlSubsetError(f"the character U+{code:04X} is not allowed", line)


def _refuse_scalar_characters(value: str, line: int) -> None:
    """Refuse a refused code point in a scalar's value, after its escapes have been decoded."""
    for char in value:
        code = ord(char)
        if code == 0x0D or _refused_character(code):
            raise YamlSubsetError(f"the character U+{code:04X} is not allowed", line)


def _starts_quoted(text: str, index: int) -> bool:
    """Whether the quote at ``index`` opens a quoted scalar: at the start, or after a separator."""
    return index == 0 or text[index - 1] in _QUOTE_OPENERS


def _strip_comment(text: str) -> str:
    """Drop a ``#`` comment: one at the start of the text or after whitespace, outside quotes."""
    quote = ""
    index = 0
    while index < len(text):
        char = text[index]
        if quote:
            if quote == "'" and char == "'":
                if index + 1 < len(text) and text[index + 1] == "'":
                    index += 2
                    continue
                quote = ""
            elif quote == '"' and char == "\\":
                index += 2
                continue
            elif quote == '"' and char == '"':
                quote = ""
        elif char in ("'", '"') and _starts_quoted(text, index):
            quote = char
        elif char == "#" and (index == 0 or text[index - 1] in " \t"):
            return text[:index]
        index += 1
    return text


def _is_sequence_entry(text: str) -> bool:
    """Whether ``text`` opens a block sequence entry (``-`` alone or followed by whitespace)."""
    return bool(_SEQUENCE_ENTRY_RE.match(text))


def _find_key_colon(text: str) -> int:
    """The index of the ``:`` that ends a plain mapping key, or ``-1`` when the text is not a mapping entry."""
    index = 0
    while True:
        found = text.find(":", index)
        if found < 0:
            return -1
        if found + 1 == len(text) or text[found + 1] == " ":
            return found
        index = found + 1


def _quoted_end(text: str, start: int) -> int:
    """The index just past the closing quote of the quoted scalar at ``start``, or ``-1`` when it is not closed."""
    quote = text[start]
    index = start + 1
    while index < len(text):
        char = text[index]
        if quote == "'":
            if char == "'":
                if index + 1 < len(text) and text[index + 1] == "'":
                    index += 2
                    continue
                return index + 1
        else:
            if char == "\\":
                index += 2
                continue
            if char == '"':
                return index + 1
        index += 1
    return -1


def _looks_like_mapping_entry(text: str) -> bool:
    """Whether ``text`` is a block mapping entry (``key:`` or ``key: value``), never a flow collection."""
    if text.startswith("[") or text.startswith("{"):
        return False
    if text.startswith("'") or text.startswith('"'):
        end = _quoted_end(text, 0)
        if end < 0:
            return False
        rest = text[end:]
        return rest.startswith(":") and (len(rest) == 1 or rest[1] == " ")
    return _find_key_colon(text) >= 0


def _plain_scalar(text: str, line: int) -> Any:
    """A plain scalar as its YAML 1.2 core type: null, boolean, decimal integer, float, or the string itself."""
    value = text.strip()
    if value == "" or value in _NULL_WORDS:
        return None
    if value in _TRUE_WORDS:
        return True
    if value in _FALSE_WORDS:
        return False
    if value[:1] in _RESERVED_STARTS:
        raise YamlSubsetError(f"a plain scalar cannot start with {value[0]!r}", line)
    if _INT_RE.match(value):
        return int(value)
    if _FLOAT_RE.match(value):
        return float(value)
    return value


def _read_quoted(text: str, start: int, line: int) -> tuple[str, int]:
    """Read the quoted scalar at ``start``; returns its value and the index just past the closing quote.

    The value is checked after its escapes are decoded, so ``"\\u0000"`` and ``"\\u001b[2J"`` are refused exactly like
    the raw characters they name.
    """
    quote = text[start]
    index = start + 1
    out: list[str] = []
    while index < len(text):
        char = text[index]
        if quote == "'":
            if char == "'":
                if index + 1 < len(text) and text[index + 1] == "'":
                    out.append("'")
                    index += 2
                    continue
                value = "".join(out)
                _refuse_scalar_characters(value, line)
                return value, index + 1
            out.append(char)
            index += 1
            continue
        if char == "\\":
            if index + 1 >= len(text):
                raise YamlSubsetError("a double-quoted scalar ends with a backslash", line)
            escape = text[index + 1]
            if escape == "\\":
                out.append("\\")
            elif escape == '"':
                out.append('"')
            elif escape == "n":
                out.append("\n")
            elif escape == "t":
                out.append("\t")
            elif escape == "/":
                out.append("/")
            elif escape == "u":
                digits = text[index + 2 : index + 6]
                if len(digits) != 4 or any(char not in "0123456789abcdefABCDEF" for char in digits):
                    raise YamlSubsetError("\\u needs four hexadecimal digits", line)
                code = int(digits, 16)
                if 0xD800 <= code <= 0xDFFF:
                    raise YamlSubsetError("\\u cannot name a surrogate code point", line)
                out.append(chr(code))
                index += 6
                continue
            else:
                raise YamlSubsetError(f"the escape \\{escape} is not supported", line)
            index += 2
            continue
        if char == '"':
            value = "".join(out)
            _refuse_scalar_characters(value, line)
            return value, index + 1
        out.append(char)
        index += 1
    raise YamlSubsetError("a quoted scalar is not closed", line)


def _split_flow(inner: str, line: int) -> list[str]:
    """Split a flow collection's body on the commas outside quotes."""
    parts: list[str] = []
    current: list[str] = []
    quote = ""
    index = 0
    while index < len(inner):
        char = inner[index]
        if quote:
            current.append(char)
            if quote == "'" and char == "'":
                if index + 1 < len(inner) and inner[index + 1] == "'":
                    current.append(inner[index + 1])
                    index += 2
                    continue
                quote = ""
            elif quote == '"' and char == "\\":
                if index + 1 < len(inner):
                    current.append(inner[index + 1])
                    index += 2
                    continue
            elif quote == '"' and char == '"':
                quote = ""
        elif char in ("'", '"') and _starts_quoted(inner, index):
            quote = char
            current.append(char)
        elif char == ",":
            parts.append("".join(current))
            current = []
        else:
            current.append(char)
        index += 1
    if quote:
        raise YamlSubsetError("a quoted scalar is not closed", line)
    parts.append("".join(current))
    return parts


def _flow_end(text: str, line: int) -> int:
    """The index of the closing bracket of the flow collection that starts ``text``; a nested one is refused."""
    opener = text[0]
    closer = "]" if opener == "[" else "}"
    quote = ""
    index = 1
    while index < len(text):
        char = text[index]
        if quote:
            if quote == "'" and char == "'":
                if index + 1 < len(text) and text[index + 1] == "'":
                    index += 2
                    continue
                quote = ""
            elif quote == '"' and char == "\\":
                index += 2
                continue
            elif quote == '"' and char == '"':
                quote = ""
        elif char in ("'", '"') and _starts_quoted(text, index):
            quote = char
        elif char in ("[", "{"):
            raise YamlSubsetError("a nested flow collection is not supported", line)
        elif char == closer:
            return index
        index += 1
    raise YamlSubsetError(f"a flow collection is not closed with {closer!r}", line)


def _find_flow_key_colon(text: str) -> int:
    """The index of the ``:`` that ends a flow mapping key, outside quotes; ``-1`` when there is none."""
    quote = ""
    index = 0
    while index < len(text):
        char = text[index]
        if quote:
            if quote == "'" and char == "'":
                if index + 1 < len(text) and text[index + 1] == "'":
                    index += 2
                    continue
                quote = ""
            elif quote == '"' and char == "\\":
                index += 2
                continue
            elif quote == '"' and char == '"':
                quote = ""
        elif char in ("'", '"') and _starts_quoted(text, index):
            quote = char
        elif char == ":" and (index + 1 == len(text) or text[index + 1] == " "):
            return index
        index += 1
    return -1


def _flow_scalar(text: str, line: int) -> Any:
    """One scalar of a flow collection: quoted (always a string) or plain (its core type).

    A scalar inside ``[...]`` or ``{...}`` goes through the same refusals as a block scalar: an anchor, an alias, a
    tag, a merge key and a complex key are refused wherever they appear.
    """
    value = text.strip()
    if value == "":
        return None
    if value[0] in ("'", '"'):
        parsed, end = _read_quoted(value, 0, line)
        if value[end:].strip():
            raise YamlSubsetError("unexpected text after a quoted scalar", line)
        return parsed
    if value[0] in ("[", "{"):
        raise YamlSubsetError("a nested flow collection is not supported", line)
    if value.startswith("&"):
        raise YamlSubsetError("an anchor (&) is not supported", line)
    if value.startswith("*"):
        raise YamlSubsetError("an alias (*) is not supported", line)
    if value.startswith("!"):
        raise YamlSubsetError("a tag (!) is not supported", line)
    if value.startswith("<<"):
        raise YamlSubsetError("a merge key (<<) is not supported", line)
    if value.startswith("? ") or value == "?":
        raise YamlSubsetError("a complex key (? ) is not supported", line)
    return _plain_scalar(value, line)


class _Parser:
    """The recursive-descent parser of one document."""

    def __init__(self, text: str) -> None:
        # ``str.split`` leaves an empty string after a final newline; it is not a line, and counting it as one would
        # give a ``|+`` block one trailing break too many.
        self._final_newline = text.endswith("\n")
        self.raw_lines = text.split("\n")
        if self.raw_lines and self.raw_lines[-1] == "":
            self.raw_lines.pop()
        self.lines: list[_Line] = []
        self._cursor = 0
        self._pending: _Line | None = None
        self._nodes = 0
        self._build_lines()

    # --- the line table ------------------------------------------------------------------------------------------

    def _build_lines(self) -> None:
        """Split the document into significant lines, refusing a tab in indentation."""
        for index, raw in enumerate(self.raw_lines):
            line = raw[:-1] if raw.endswith("\r") else raw
            indent = 0
            while indent < len(line) and line[indent] == " ":
                indent += 1
            if indent < len(line) and line[indent] == "\t":
                raise YamlSubsetError("a tab is not allowed in indentation", index + 1)
            content = _strip_comment(line[indent:]).rstrip()
            if not content:
                continue
            self.lines.append(_Line(index + 1, indent, content, index))

    def _peek(self) -> _Line | None:
        if self._pending is not None:
            return self._pending
        if self._cursor >= len(self.lines):
            return None
        return self.lines[self._cursor]

    def _advance(self) -> None:
        if self._pending is not None:
            self._pending = None
            return
        self._cursor += 1

    def _push(self, line: _Line) -> None:
        self._pending = line

    def _count_node(self, line: int) -> None:
        self._nodes += 1
        if self._nodes > MAX_NODES:
            raise YamlSubsetError(f"the document has more than {MAX_NODES} nodes", line)

    def _check_depth(self, depth: int, line: int) -> None:
        if depth > MAX_DEPTH:
            raise YamlSubsetError(f"nesting is deeper than {MAX_DEPTH} levels", line)

    # --- the document --------------------------------------------------------------------------------------------

    def parse(self) -> Any:
        """Parse the document's single root node."""
        self._document_markers()
        line = self._peek()
        if line is None:
            return None
        value = self._parse_block(line.indent, 1)
        leftover = self._peek()
        if leftover is not None:
            raise YamlSubsetError("unexpected content after the document's root", leftover.number)
        return value

    def _document_markers(self) -> None:
        """Accept one leading ``---``; refuse a second one, ``...`` and ``%`` directives."""
        seen_start = False
        kept: list[_Line] = []
        for line in self.lines:
            text = line.text
            # A marker is only a marker at the document's own indentation: an indented ``---`` is a block scalar's
            # content, and refusing it here would refuse a document the reader can read.
            if line.indent == 0 and text.startswith("%"):
                raise YamlSubsetError("a % directive is not supported", line.number)
            if line.indent == 0 and text == "...":
                raise YamlSubsetError("a document end marker (...) is not supported", line.number)
            if line.indent == 0 and text == "---":
                if seen_start or kept:
                    raise YamlSubsetError("only one document is allowed", line.number)
                seen_start = True
                continue
            if line.indent == 0 and text.startswith("--- "):
                raise YamlSubsetError("a document start marker must be on its own line", line.number)
            kept.append(line)
        self.lines = kept

    # --- blocks --------------------------------------------------------------------------------------------------

    def _parse_block(self, indent: int, depth: int) -> Any:
        """Parse the block node whose first line is at ``indent``."""
        line = self._peek()
        if line is None:
            return None
        self._check_depth(depth, line.number)
        if line.indent < indent:
            return None
        if line.indent > indent:
            raise YamlSubsetError("unexpected indentation", line.number)
        if _is_sequence_entry(line.text):
            return self._parse_sequence(indent, depth)
        return self._parse_mapping(indent, depth)

    def _parse_sequence(self, indent: int, depth: int) -> list[Any]:
        """Parse a block sequence at ``indent``."""
        items: list[Any] = []
        self._count_node(self._peek().number if self._peek() is not None else 1)
        while True:
            line = self._peek()
            if line is None or line.indent != indent or not _is_sequence_entry(line.text):
                break
            self._advance()
            rest = line.text[1:]
            stripped = rest.lstrip(" ")
            if not stripped:
                following = self._peek()
                if following is not None and following.indent > indent:
                    items.append(self._parse_block(following.indent, depth + 1))
                else:
                    self._count_node(line.number)
                    items.append(None)
                continue
            content_indent = indent + 1 + (len(rest) - len(stripped))
            synthetic = _Line(line.number, content_indent, stripped, line.raw_index)
            items.append(self._parse_inline(synthetic, depth + 1, indent))
        return items

    def _parse_mapping(self, indent: int, depth: int) -> dict[str, Any]:
        """Parse a block mapping at ``indent``; a duplicate key is refused."""
        result: dict[str, Any] = {}
        first = self._peek()
        self._count_node(first.number if first is not None else 1)
        while True:
            line = self._peek()
            if line is None or line.indent != indent:
                break
            if _is_sequence_entry(line.text):
                break
            key, rest, rest_column = self._split_key(line)
            self._advance()
            if key in result:
                raise YamlSubsetError(f"duplicate key {key!r}", line.number)
            if rest and _looks_like_mapping_entry(rest):
                raise YamlSubsetError(
                    "a mapping value cannot be another mapping on the same line", line.number
                )
            if rest and _is_sequence_entry(rest):
                raise YamlSubsetError(
                    "a sequence entry cannot start on the same line as its key", line.number
                )
            if rest == "":
                following = self._peek()
                if following is not None and following.indent > indent:
                    result[key] = self._parse_block(following.indent, depth + 1)
                elif following is not None and following.indent == indent and _is_sequence_entry(following.text):
                    result[key] = self._parse_sequence(indent, depth + 1)
                else:
                    self._count_node(line.number)
                    result[key] = None
                continue
            synthetic = _Line(line.number, rest_column, rest, line.raw_index)
            result[key] = self._parse_inline(synthetic, depth + 1, indent)
        return result

    def _split_key(self, line: _Line) -> tuple[str, str, int]:
        """Split ``key: value`` into the key, the value text and the value's column."""
        text = line.text
        if text.startswith("<<"):
            raise YamlSubsetError("a merge key (<<) is not supported", line.number)
        if text.startswith("? ") or text == "?":
            raise YamlSubsetError("a complex key (? ) is not supported", line.number)
        if text.startswith("&"):
            raise YamlSubsetError("an anchor (&) is not supported", line.number)
        if text.startswith("*"):
            raise YamlSubsetError("an alias (*) is not supported", line.number)
        if text.startswith("!"):
            raise YamlSubsetError("a tag (!) is not supported", line.number)
        if text.startswith("'") or text.startswith('"'):
            key, end = _read_quoted(text, 0, line.number)
            rest = text[end:]
            if not rest.startswith(":"):
                raise YamlSubsetError("a mapping key must be followed by ':'", line.number)
            after = rest[1:]
            if after and not after.startswith(" "):
                raise YamlSubsetError("a mapping key must be followed by ': '", line.number)
            stripped = after.lstrip(" ")
            return key, stripped, line.indent + end + 1 + (len(after) - len(stripped))
        index = _find_key_colon(text)
        if index < 0:
            raise YamlSubsetError("expected 'key: value'", line.number)
        key = text[:index].rstrip()
        if not key:
            raise YamlSubsetError("a mapping key cannot be empty", line.number)
        after = text[index + 1 :]
        stripped = after.lstrip(" ")
        return key, stripped, line.indent + index + 1 + (len(after) - len(stripped))

    # --- values --------------------------------------------------------------------------------------------------

    def _parse_inline(self, line: _Line, depth: int, parent_indent: int) -> Any:
        """Parse the value that starts on ``line``; ``parent_indent`` is the enclosing block's indentation."""
        text = line.text
        self._check_depth(depth, line.number)
        if text.startswith("&"):
            raise YamlSubsetError("an anchor (&) is not supported", line.number)
        if text.startswith("*"):
            raise YamlSubsetError("an alias (*) is not supported", line.number)
        if text.startswith("!"):
            raise YamlSubsetError("a tag (!) is not supported", line.number)
        if text.startswith("? ") or text == "?":
            raise YamlSubsetError("a complex key (? ) is not supported", line.number)
        if text.startswith("|") or text.startswith(">"):
            return self._parse_block_scalar(line, parent_indent)
        if text.startswith("["):
            return self._parse_flow_sequence(line)
        if text.startswith("{"):
            return self._parse_flow_mapping(line)
        # A mapping entry is checked before a quoted scalar: ``- "type": volume`` is a mapping item whose first key
        # is quoted, not a quoted scalar followed by text.
        if _looks_like_mapping_entry(text):
            self._push(line)
            return self._parse_mapping(line.indent, depth)
        if text.startswith("'") or text.startswith('"'):
            value, end = _read_quoted(text, 0, line.number)
            if text[end:].strip():
                raise YamlSubsetError("unexpected text after a quoted scalar", line.number)
            self._count_node(line.number)
            return value
        if _is_sequence_entry(text):
            self._push(line)
            return self._parse_sequence(line.indent, depth)
        value = _plain_scalar(text, line.number)
        self._count_node(line.number)
        following = self._peek()
        if following is not None and following.indent > parent_indent:
            raise YamlSubsetError(
                "a plain scalar that continues on the next line is ambiguous", following.number
            )
        return value

    def _parse_flow_sequence(self, line: _Line) -> list[Any]:
        """Parse a flow sequence of scalars; a nested flow collection is refused.

        The collection and every item count toward :data:`MAX_NODES`, so a flow list cannot hold more nodes than a
        block sequence of the same size.
        """
        text = line.text
        end = _flow_end(text, line.number)
        if text[end + 1 :].strip():
            raise YamlSubsetError("unexpected text after a flow sequence", line.number)
        inner = text[1:end]
        items: list[Any] = []
        self._count_node(line.number)
        if inner.strip():
            for part in _split_flow(inner, line.number):
                if not part.strip():
                    continue
                self._count_node(line.number)
                items.append(_flow_scalar(part, line.number))
        return items

    def _parse_flow_mapping(self, line: _Line) -> dict[str, Any]:
        """Parse an empty flow mapping or a flat one of scalars; a nested flow collection is refused.

        The collection and every entry count toward :data:`MAX_NODES`, and a quoted key may hold ``: ``.
        """
        text = line.text
        end = _flow_end(text, line.number)
        if text[end + 1 :].strip():
            raise YamlSubsetError("unexpected text after a flow mapping", line.number)
        inner = text[1:end]
        result: dict[str, Any] = {}
        self._count_node(line.number)
        if inner.strip():
            for part in _split_flow(inner, line.number):
                if not part.strip():
                    continue
                index = _find_flow_key_colon(part)
                if index < 0:
                    raise YamlSubsetError("a flow mapping entry must be 'key: value'", line.number)
                key_text = part[:index].strip()
                if not key_text:
                    raise YamlSubsetError("a flow mapping key cannot be empty", line.number)
                self._count_node(line.number)
                key = _flow_scalar(key_text, line.number)
                if not isinstance(key, str):
                    key = str(key)
                if key in result:
                    raise YamlSubsetError(f"duplicate key {key!r}", line.number)
                result[key] = _flow_scalar(part[index + 1 :], line.number)
        return result

    def _parse_block_scalar(self, line: _Line, parent_indent: int) -> str:
        """Parse a literal (``|``) or folded (``>``) block scalar with optional ``-``/``+`` chomping."""
        text = line.text
        style = text[0]
        rest = text[1:]
        chomping = ""
        if rest[:1] in ("-", "+"):
            chomping = rest[0]
            rest = rest[1:]
        if rest.strip():
            raise YamlSubsetError(
                "a block scalar's header takes only '-' or '+'; an indentation indicator is not supported",
                line.number,
            )
        content_indent: int | None = None
        index = line.raw_index + 1
        while index < len(self.raw_lines):
            raw = self.raw_lines[index]
            raw = raw[:-1] if raw.endswith("\r") else raw
            if not raw.strip():
                index += 1
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            if indent <= parent_indent:
                break
            content_indent = indent
            break
        if content_indent is None:
            self._advance_past_raw(line.raw_index + 1)
            self._count_node(line.number)
            return ""
        body: list[str] = []
        index = line.raw_index + 1
        while index < len(self.raw_lines):
            raw = self.raw_lines[index]
            raw = raw[:-1] if raw.endswith("\r") else raw
            if not raw.strip():
                body.append("")
                index += 1
                continue
            indent = len(raw) - len(raw.lstrip(" "))
            if indent < content_indent:
                break
            body.append(raw[content_indent:])
            index += 1
        self._advance_past_raw(index)
        self._count_node(line.number)
        # A body that runs to the end of the document keeps its last break only when the input ends with one.
        final_break = self._final_newline if index >= len(self.raw_lines) else True
        return _chomp(body, style=style, chomping=chomping, final_break=final_break)

    def _advance_past_raw(self, end_raw: int) -> None:
        """Move the significant-line cursor past every line whose raw index is below ``end_raw``."""
        while self._cursor < len(self.lines) and self.lines[self._cursor].raw_index < end_raw:
            self._cursor += 1


def _chomp(body: list[str], *, style: str, chomping: str, final_break: bool = True) -> str:
    """Join a block scalar's body lines and apply the chomping indicator.

    ``final_break`` says whether the last body line was followed by a line break in the input; ``|+`` keeps exactly
    the trailing breaks the input holds, never one more.
    """
    trailing = 0
    for text in reversed(body):
        if text.strip():
            break
        trailing += 1
    core_lines = body[: len(body) - trailing] if trailing else list(body)
    if style == "|":
        core = "\n".join(core_lines)
    else:
        core = _fold(core_lines)
    if chomping == "-":
        return core
    if chomping == "+":
        if not core_lines:
            return "\n" * trailing
        return core + "\n" * (trailing + 1 if final_break else trailing)
    if not core_lines:
        return ""
    return core + "\n" if final_break else core


def _fold(lines: list[str]) -> str:
    """Fold a ``>`` block: a single line break becomes a space, a blank line becomes a newline."""
    out: list[str] = []
    previous = ""
    for text in lines:
        if not text.strip():
            out.append("\n")
            previous = "blank"
            continue
        indented = text[:1] in (" ", "\t")
        if previous == "" or previous == "blank":
            pass
        elif indented or previous == "indented":
            out.append("\n")
        else:
            out.append(" ")
        out.append(text)
        previous = "indented" if indented else "text"
    return "".join(out)


__all__ = [
    "MAX_COMPOSE_BYTES",
    "MAX_DEPTH",
    "MAX_NODES",
    "YamlSubsetError",
    "parse_yaml",
]
