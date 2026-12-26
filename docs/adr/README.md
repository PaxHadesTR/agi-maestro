# Architecture decision records

| ADR | Title |
|---|---|
| [0001](0001-identity-and-principles.md) | Identity and principles |
| [0002](0002-package-layout.md) | Package layout |
| [0003](0003-coexistence-and-migration.md) | Coexistence with the Antigravity Auditor and migration strategy |
| [0004](0004-paths-and-configuration.md) | Paths and configuration |
| [0005](0005-database-and-migrations.md) | Database and migrations |
| [0006](0006-agent-backends-and-routing.md) | Agent backends and routing |
| [0007](0007-trust-model.md) | Trust model |
| [0008](0008-internationalization.md) | Internationalization |
| [0009](0009-development-workflow.md) | Development workflow |
| [0010](0010-platform-support.md) | Platform support (Windows, Linux, macOS) |
| [0011](0011-backend-interface-and-dispatcher.md) | Backend interface, dispatcher and routing table |
| [0012](0012-headless-fixes.md) | Headless fixes |
| [0013](0013-interfaces-and-advisor.md) | Interfaces and the advisor |
| [0014](0014-audit-checks-evidence-and-profiles.md) | Audit checks, evidence classes and profiles |
| [0015](0015-engine.md) | The Engine: background service, job queue, scheduler, local API |
| [0016](0016-additions.md) | Phase 7, the additions |
| [0017](0017-runtime-context.md) | The runtime context for UI and benchmark checks |
| [0018](0018-gui.md) | The GUI on the local HTTP API |
| [0019](0019-full-control-from-the-gui.md) | Full control from the GUI, the advisor's permission modes, and alerts |
| [0020](0020-waiting-cards-and-report-publishing.md) | Permission cards that wait for the owner, and publishing reports to the repository |
| [0021](0021-optional-remote-embedding-providers.md) | Optional remote embedding providers |
| [0022](0022-tray-icon.md) | A notification-area icon for the Engine and the GUI |
| [0023](0023-claude-code-worker-and-small-pools.md) | Claude Code as a top-tier worker with quota spillover, and pools too small to use |
| [0024](0024-the-advisor-keeps-the-routing-table.md) | The advisor keeps the routing table: facts from the program, judgement from the advisor, learning from real work |
| [0025](0025-the-program-looks-after-itself.md) | The program looks after itself: repairs by rule, tuned settings, the upkeep review, updates, and the journal |
| [0026](0026-ready-for-a-first-time-user.md) | Ready for a first-time user: installations that keep to themselves, repositories that run nothing, a first routing table from true facts |

A new decision gets the next number. An ADR is never edited to reverse a decision. Instead, a new ADR supersedes it,
and the old one's status links to the new one.
