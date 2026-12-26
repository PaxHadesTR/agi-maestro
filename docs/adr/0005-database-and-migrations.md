# ADR 0005: Database and migrations

Status: accepted (2026-11-27)

## Context

- **Schema changes.** v1 changes the schema in four ways:
  - `CREATE TABLE IF NOT EXISTS`;
  - `_ensure_column` calls;
  - table rebuilds for legacy constraints;
  - migration functions recorded as versions 1-12 in `schema_migrations`.
- **When they run.** `initialize()` runs on every start and applies all of this unconditionally;
  `schema_migrations` is bookkeeping, not a gate. `initialize()` takes no backup. Backups exist only as explicit
  commands (`backup`, `recover`) and in the PowerShell installer.
- **Retention.** There is none: events, logs and backups grow without limit.

## Decision

- **Storage.** SQLite in WAL mode, accessed only through `agi_maestro.storage`. Connections are always closed;
  Windows keeps WAL/SHM handles open otherwise.
- **Versioned migrations.**
  - `PRAGMA user_version` holds the schema version, and migrations are an ordered list of functions.
  - Pending migrations run in one transaction each, and only after an automatic online backup
    (`backups/pre-migration-<version>-<timestamp>.db`) has been taken and checked.
  - A database with a version newer than the program is refused. It is never opened or rewritten.
- **The v1 schema is migration 1.** The first migration produces the schema v1 has today: every table, every
  `_ensure_column`, the policy tables of `apply_policy`, every index. "The same schema" is checked by a normalized
  comparison, not by DDL text, because v1 table rebuilds change column order. For every table the test compares
  sorted column names and types, constraints, indexes and triggers, between a fresh database and an imported v1
  database.
- **Importing v1 data.** The command is `agimaestro import-v1 --from <path to auditor.db>`.
  - It copies the database with the SQLite backup API into AGI Maestro's data directory, checks the integrity of the
    copy and migrates the copy *before* it takes the target's place: a copy that fails a migration leaves the live
    database exactly as it was.
  - The v1 database is opened read-only and is never written.
  - Re-running the import requires `--replace`, and it backs up the current AGI Maestro database first.
- **Restoring.** `agimaestro restore [--file <backup>]` (human-only) replaces a database this program refuses — corrupt,
  written by a newer version, half-migrated — with a verified backup: the current file is kept as
  `backups/damaged-<timestamp>.db` with its `-wal`/`-shm`, the verified copy takes its place in one rename, and
  `initialize()` then migrates it forward. `verify-backup --restore-to` writes other targets only.
- **Retention.** Configurable limits for events, JSONL logs, worker logs and backups, applied by a maintenance
  command. The daemon applies them on a schedule in phase 5.

## Consequences

- Every schema change is explicit, ordered, backed up and testable (migration tests start from a v1-shaped
  database).
- Cutover ([ADR 0003](0003-coexistence-and-migration.md)) is the same import, run one last time.
