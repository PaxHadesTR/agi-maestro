# ADR 0008: Internationalization

Status: accepted (2026-11-27)

## Decision

- **Default language.** User-facing text (CLI messages, report scaffolding, later the GUI) is in English by
  default, and **Turkish** is available as an option.
- **Message catalogs.** Strings live in catalogs (`agi_maestro/i18n/en.json`, `tr.json`) keyed by stable ids. The
  catalogs that exist today are the GUI's (`agi_maestro/ui/i18n/en.json`, `tr.json`), the tray icon's
  (`agi_maestro/tray/strings.py`) and the desktop and webhook notifications' (`agi_maestro/notification_text.py`,
  keyed by the notification's event and formatted with the row's params since ADR 0015 §6).
  - The language is chosen by `--lang`, then `AGI_MAESTRO_LANG`, then `config.toml`, then the system locale.
  - A missing key falls back to English.
  - A test keeps the catalogs in sync.
  - A notification's stored row keeps the program's English title; only the text a channel delivers is translated, so
    the API, the MCP tool and `notify list` answer the same words in every language.
- **Machine-readable output is never translated.** This covers `--json` output, statuses, event names, error codes,
  database values and MCP tool contracts, so scripts and AI clients behave the same in every language.
- **Model prompts stay in English.** Content produced by models (finding titles, rationales) is shown as produced.
  Translating it would cost a model call and is optional (a later feature).
- **Documentation.** Repository documentation is in English. A Turkish user guide can follow with the GUI.

## Consequences

- New user-facing strings go through the catalog from the start. Existing v1 strings move into it as their modules
  are touched; a lint test keeps the count of untranslated literals from growing.
