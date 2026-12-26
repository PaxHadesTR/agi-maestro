"""`python -m agi_maestro <command>`: the same as the `agimaestro` command.

A leading `--env-file <path>` is applied before `agi_maestro.cli` is imported: the CLI computes its paths at import,
and the Windows autostart action has no other way to carry the environment (ADR 0015 §1, §9).
"""

from __future__ import annotations

import json
import os
import sys
from pathlib import Path
from typing import Sequence

from agi_maestro.osplatform import ENV_FILE_NAMES

ENV_FILE_FLAG = "--env-file"


class EnvFileError(ValueError):
    """An `--env-file` that cannot be applied: the process exits 2 and says why."""


def load_env_file(path: Path | str) -> dict[str, str]:
    """Read and validate an `engine-env.json`: a JSON object of strings, and only the names an entry keeps.

    Anything else is refused, so a hand-edited file cannot set an unrelated variable (a token, a proxy) in the
    Engine's environment.
    """
    target = Path(path)
    try:
        # utf-8-sig: a file saved by Windows PowerShell 5.1 or Notepad starts with a byte-order mark.
        raw = target.read_text(encoding="utf-8-sig")
    except (OSError, UnicodeDecodeError) as exc:
        raise EnvFileError(f"cannot read the environment file {target}: {exc}") from None
    try:
        document = json.loads(raw)
    except ValueError as exc:
        raise EnvFileError(f"the environment file {target} is not valid JSON: {exc}") from None
    if not isinstance(document, dict):
        raise EnvFileError(
            f"the environment file {target} must hold a JSON object, not {type(document).__name__}"
        )
    unknown = sorted(str(key) for key in document if key not in ENV_FILE_NAMES)
    if unknown:
        raise EnvFileError(
            f"the environment file {target} sets {', '.join(unknown)}; only "
            f"{', '.join(sorted(ENV_FILE_NAMES))} may travel in it"
        )
    for key, value in document.items():
        if not isinstance(value, str):
            raise EnvFileError(
                f"the environment file {target} sets {key} to {type(value).__name__}, not a string"
            )
    return {str(key): value for key, value in document.items()}


def apply_env_file(argv: Sequence[str]) -> list[str]:
    """Consume a leading `--env-file <path>`, set its names in `os.environ`, and return the remaining arguments.

    Without the flag nothing changes. A file that cannot be applied raises :class:`EnvFileError`, so the caller
    refuses the start instead of running the Engine against the wrong data directory.
    """
    args = [str(part) for part in argv]
    if not args or args[0] != ENV_FILE_FLAG:
        return args
    if len(args) < 2:
        raise EnvFileError(f"{ENV_FILE_FLAG} needs a path")
    for name, value in load_env_file(args[1]).items():
        os.environ[name] = value
    return args[2:]


def _write_error(message: str) -> None:
    """One line on stderr, when there is one: the Windows action runs under ``pythonw.exe``, where stderr is None."""
    stream = sys.stderr
    if stream is None:
        return
    print(message, file=stream)


def main(argv: Sequence[str] | None = None) -> None:
    """Apply `--env-file`, then run the CLI. A file that cannot be applied exits 2."""
    args = list(sys.argv[1:] if argv is None else argv)
    try:
        rest = apply_env_file(args)
    except EnvFileError as exc:
        _write_error(f"agi-maestro: {exc}")
        raise SystemExit(2) from None
    sys.argv = [sys.argv[0], *rest]
    # The Engine and its jobs run under pythonw.exe: their git, docker and test children must not open windows.
    from agi_maestro.osplatform import hide_child_consoles_when_windowless

    hide_child_consoles_when_windowless()
    from agi_maestro.cli import run

    run()


if __name__ == "__main__":
    main()
