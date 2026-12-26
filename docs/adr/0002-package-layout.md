# ADR 0002: Package layout

Status: accepted (2026-11-27)

## Context

Today the code is a flat folder of modules (`core/*.py`, about 54k lines). The modules import each other as
top-level names (`from db import connect`), and the tests put `core/` on `sys.path`. `pyproject.toml` declares no
package and no entry point, so the program cannot be installed with `pip`, `pipx` or `uv tool`. It runs as
`python core/cli.py`.

## Decision

- **Layout.** Use a `src` layout with one importable package: `src/agi_maestro/`.
- **Command.** The console command is `agimaestro`; `python -m agi_maestro` is equivalent. A plain `maestro` is not
  used because it clashes with existing CLIs.
- **Python.** Version 3.11 or newer, as today (`tomllib`). The standard library comes first; any third-party dependency
  is an optional extra.
- **Target structure.** Reached step by step. Each move is mechanical and keeps the tests green:

```
src/agi_maestro/
  domain/        findings, lifecycle, evidence gate, duplicate merging, policies (no I/O to agents)
  storage/       SQLite access, migrations, backups, retention
  pipeline/      audit, verification, remediation planning, execution, delivery, reports
  agents/        backend interface, backends (agy, vibe, codex, claude, ollama ...), discovery, quota readers
  routing/       the single router: task -> model chain, evidence, reservations, independence rules
  engine/        jobs, locks, scheduler, recovery, notifications (daemon later)
  service/       the application API used by every interface
  interfaces/    cli/, mcp/ (and later http/ for the GUI)
  i18n/          message catalogs (ADR 0008)
```

- **First move: rename, don't regroup.** The modules first move as they are into `agi_maestro/` (flat). A script
  rewrites the imports deterministically, not by hand, and the tests import the package instead of patching
  `sys.path`. Regrouping into the subpackages above happens later, module by module, with each move as its own
  small diff.

- **Entry points that other programs store do not depend on file paths.** These are the MCP client configuration,
  the scheduled task and background workers. Today they store `core/cli.py` or `core/mcp_server.py` paths derived
  from `__file__` (`mcp_server.register_mcp_server_config`, `cli` `schedule install`, the verifier Sidecar spec).
  They become `<python> -m agi_maestro <command>`. A test fails if a stored command contains a source file path.
- **Prompts are package data.** The audit and verification protocols live in `agi_maestro/prompts/`
  ([ADR 0001](0001-identity-and-principles.md)).

## Consequences

- Imports change in every module and test once, mechanically, in one reviewable commit.
- Legacy layers that no live path needs are removed before the regrouping, so dead code is never moved
  ([ADR 0003](0003-coexistence-and-migration.md)).
