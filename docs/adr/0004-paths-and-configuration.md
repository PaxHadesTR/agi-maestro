# ADR 0004: Paths and configuration

Status: accepted (2026-11-27)

## Context

v1 resolves paths in many places:

- the `ANTIGRAVITY_AUDITOR_HOME` / `_DB` / `_GEMINI_HOME` environment variables;
- `Path(__file__).parents[1]`;
- a fixed `%LOCALAPPDATA%\AntigravityAuditor`;
- `~/.gemini`.

Settings are spread over environment variables, database tables and constants in the code. One location was found
pointing at a fixed directory (fixed before this ADR).

## Decision

- **One module resolves every path.** Only this module computes default locations; other code receives explicit
  paths or asks this module. A test fails if another module reads an environment variable, `__file__` or the home
  directory to find a path. The module provides these defaults:

| What | Windows | Linux / macOS | Override |
|---|---|---|---|
| Data directory | `%LOCALAPPDATA%\agi-maestro` | `$XDG_DATA_HOME/agi-maestro` (default `~/.local/share/agi-maestro`) | `AGI_MAESTRO_HOME` |
| Config file | `%APPDATA%\agi-maestro\config.toml` | `$XDG_CONFIG_HOME/agi-maestro/config.toml` | `AGI_MAESTRO_CONFIG` |

  The data directory has a fixed layout: `database/`, `logs/`, `reports/`, `worktrees/`, `locks/`, `backups/`,
  `cache/`.
- **One configuration source with a fixed precedence:** command-line option > environment variable > `config.toml` >
  built-in default. The settings that go in `config.toml`:
  - the user policies of [ADR 0006](0006-agent-backends-and-routing.md). These can only **narrow** what the code
    allows, never widen it: deny a model family on a backend, mark a backend as never a worker, lower limits;
  - the language ([ADR 0008](0008-internationalization.md));
  - limits.

  Per-project settings stay in the database and are changed through the CLI.
- **The hard policy stays in code.** It says which backend may run which model families for which task, and it
  fails closed: an unknown pair is denied (`model_registry.HARD_POLICIES`). Changing it is a reviewed code change. The
  configuration file is applied on top of it as a filter.
- **The `ANTIGRAVITY_*` names are not read.** The v1 install keeps them; the separation is deliberate
  ([ADR 0003](0003-coexistence-and-migration.md)).
- **Tests use a throw-away home.** Every test runs with `AGI_MAESTRO_HOME` and `AGI_MAESTRO_CONFIG` pointing to a
  temporary directory, so no test can touch a real install.

## Consequences

- Moving the data directory, running two profiles or testing in isolation needs one variable, not a code change.
- A future GUI reads and writes the same `config.toml` through the service layer.
