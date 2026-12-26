"""The CLI's documented exit codes (ADR 0013 §5, `docs/cli.md`).

One place for the numbers and for the exceptions that carry them, so a command never spells an exit code out
itself. ``run()`` maps every exception to its code: a :class:`CliExit` to its own ``code``, anything else to
:data:`ERROR`.
The classes are both a ``RuntimeError`` and a ``SystemExit``:

- a ``RuntimeError``, so the pipeline's own ``except Exception`` handlers keep recording the failure (a
  ``NoBackend`` raised while dispatching an audit still marks the run FAILED) and existing callers and tests that
  expect a ``RuntimeError`` keep working;
- a ``SystemExit``, so a caller that runs ``main()`` directly (the tests, a library user) sees the documented exit
  code instead of a traceback, exactly as ``raise SystemExit(3)`` did before.
"""

from __future__ import annotations

OK = 0
ERROR = 1
USAGE = 2  # a bad command line: argparse, or a `--checks` spec the catalog cannot honour
NEEDS_HUMAN = 3  # an approval or a decision is needed
REFUSED = 4  # refused by policy or a gate
NO_BACKEND = 5  # no eligible backend or model
STALE = 6  # a stale snapshot or a conflicting state


class CliExit(RuntimeError, SystemExit):
    """An error that carries the exit code the CLI reports for it."""

    code = ERROR

    def __init__(self, message: str = "") -> None:
        super().__init__(message)
        self.code = type(self).code


class Usage(CliExit):
    """A bad command line the parser cannot catch: a ``--checks`` spec the catalog cannot honour (ADR 0014 §5)."""

    code = USAGE


class NeedsHuman(CliExit):
    """An approval or a decision is needed: an interactive terminal, or a human's answer."""

    code = NEEDS_HUMAN


class Refused(CliExit):
    """A policy or a gate refused the action."""

    code = REFUSED


class NoBackend(CliExit):
    """No eligible backend or model can run the task."""

    code = NO_BACKEND


class StaleState(CliExit):
    """A stale snapshot or a conflicting state blocks the action."""

    code = STALE
