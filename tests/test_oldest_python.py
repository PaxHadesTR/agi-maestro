"""The program runs on the oldest Python it names, and its package is complete and can still be built next year.

The suites run on newer interpreters, so a line only they can read passes every other test and stops the program at its
start on the oldest one.
"""

from __future__ import annotations

import ast
import io
import re
import sys
import tokenize
import tomllib
from pathlib import Path

import pytest

import agi_maestro

ROOT = Path(__file__).resolve().parents[1]
PACKAGE = ROOT / "src" / "agi_maestro"
PYPROJECT = tomllib.loads((ROOT / "pyproject.toml").read_text(encoding="utf-8"))
OLDEST = tuple(int(part) for part in re.findall(r"\d+", PYPROJECT["project"]["requires-python"]))
SOURCES = sorted([*PACKAGE.rglob("*.py"), *(ROOT / ".github").rglob("*.py")])


def _newer_f_strings(source: str) -> list[int]:
    """The lines whose f-string only Python 3.12 reads: inside a field, 3.11 allows no backslash, no comment, no line
    break and not the quote the f-string is written in (PEP 701)."""
    found: list[int] = []
    open_strings: list[list] = []  # [quote, how many of its fields are open], the innermost last
    for token in tokenize.generate_tokens(io.StringIO(source).readline):
        outer = [quote for quote, fields in open_strings if fields]
        if token.type in (tokenize.STRING, tokenize.FSTRING_START):
            quote = re.sub(r"^[A-Za-z]*", "", token.string)
            quote = quote[:3] if quote[:3] in ("'''", '"""') else quote[:1]
            if any(quote == one or (len(one) == 1 and quote[0] == one) for one in outer):
                found.append(token.start[0])
        if outer and ("\\" in token.string or token.type == tokenize.COMMENT
                      or (token.type == tokenize.NL and any(len(one) == 1 for one in outer))):
            # The literal part of the innermost f-string is not inside one of its own fields.
            if token.type != tokenize.FSTRING_MIDDLE or any(fields for _quote, fields in open_strings[:-1]):
                found.append(token.start[0])
        if token.type == tokenize.FSTRING_START:
            open_strings.append([quote, 0])
        elif token.type == tokenize.FSTRING_END:
            open_strings.pop()
        elif open_strings and token.type == tokenize.OP and token.string in "{}":
            open_strings[-1][1] += 1 if token.string == "{" else -1
    return sorted(set(found))


needs_new_tokens = pytest.mark.skipif(sys.version_info < (3, 12), reason="Python 3.11 refuses such a line itself")


@needs_new_tokens
@pytest.mark.parametrize("line", [
    r'''f"{' \u00b7 '.join(parts)}"''',
    r'''f"{one:<{width}} {'\n'.join(parts)}"''',
    """f'{row['key']}'""",
    '''f"{row["key"]!r}"''',
    '''f"{f'{"x"}'}"''',
    "f'{(\none)}'",
    "f'''{one # why\n}'''",
])
def test_the_scan_sees_what_only_a_newer_python_reads(line: str) -> None:
    ast.parse(line)
    assert _newer_f_strings(line) != []


@needs_new_tokens
@pytest.mark.parametrize("line", [
    r'''f"\u00b7 {one} \n"''',
    '''f"{row['key']:<{width}}"''',
    '''f"""{row["key"]} {row['key']}"""''',
    '''f"{{'a'}} {one}" "\\n"''',
    '''f"{ {'a': 1}['a'] }"''',
    "f'''{(\none)}'''",
])
def test_the_scan_leaves_what_every_python_reads(line: str) -> None:
    assert _newer_f_strings(line) == []


@needs_new_tokens
def test_the_oldest_supported_python_reads_every_module() -> None:
    assert OLDEST == (3, 11)  # a newer minimum makes the f-string rule below unnecessary
    unreadable = []
    for path in SOURCES:
        source = path.read_text(encoding="utf-8")
        ast.parse(source, filename=str(path), feature_version=OLDEST)
        unreadable += [f"{path.relative_to(ROOT).as_posix()}:{line}" for line in _newer_f_strings(source)]
    assert unreadable == []


def test_the_licence_is_written_in_the_form_build_tools_keep() -> None:
    """setuptools builds no package with the older form, a table, from 18 February 2027 on."""
    assert PYPROJECT["project"]["license"] == "MIT"
    assert PYPROJECT["project"]["license-files"] == ["LICENSE"]
    assert PYPROJECT["build-system"]["requires"] == ["setuptools>=77"]  # the first version that reads this form


def test_the_program_and_its_package_name_one_version() -> None:
    """An update compares the version the program answers with the release tags, which follow the package's."""
    assert PYPROJECT["project"]["version"] == agi_maestro.__version__


def test_every_file_of_the_program_is_in_the_package() -> None:
    """A data file outside the list is missing from an installed copy, and no test from the source tree notices."""
    listed = {path for pattern in PYPROJECT["tool"]["setuptools"]["package-data"]["agi_maestro"]
              for path in PACKAGE.glob(pattern)}
    missing = []
    for path in PACKAGE.rglob("*"):
        if not path.is_file() or "__pycache__" in path.parts or path in listed:
            continue
        folders = [folder for folder in path.parents if folder == PACKAGE or PACKAGE in folder.parents]
        if path.suffix != ".py" or not all((folder / "__init__.py").is_file() for folder in folders):
            missing.append(path.relative_to(PACKAGE).as_posix())
    assert missing == []
