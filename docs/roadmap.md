# Roadmap

What the program does today was built in ten phases. Each ended at a gate: green tests on Windows and Linux, a review
by a model of another family, and a real run on a sample project.

| Phase | What it brought | Decision |
|---|---|---|
| 0-1 | One package, one command, one platform layer for Windows, Linux and macOS, versioned migrations | [ADR 0002](adr/0002-package-layout.md), [0005](adr/0005-database-and-migrations.md), [0010](adr/0010-platform-support.md) |
| 2 | Agent backends behind one interface, discovery, quotas, a router under the user's policies, independent verification | [ADR 0011](adr/0011-backend-interface-and-dispatcher.md) |
| 3 | Fixes in a disposable worktree: diff policy, tests in a sandbox, a review by another family, delivery | [ADR 0012](adr/0012-headless-fixes.md) |
| 4 | The whole program from the terminal, an MCP server with tokens, the advisor | [ADR 0013](adr/0013-interfaces-and-advisor.md) |
| 5 | Audit checks with evidence classes, profiles, incremental audits, non-AI scanners | [ADR 0014](adr/0014-audit-checks-evidence-and-profiles.md) |
| 6 | The Engine: jobs, schedules, the local API, notifications, retention, start at login | [ADR 0015](adr/0015-engine.md) |
| 7 | Runtime signals, UI and benchmark checks, the usage dashboard, matching by meaning, SARIF, learning from decisions | [ADR 0016](adr/0016-additions.md), [0017](adr/0017-runtime-context.md) |
| 8-9 | The GUI, and full control from it | [ADR 0018](adr/0018-gui.md), [0019](adr/0019-full-control-from-the-gui.md) |
| Release | The advisor keeps the routing table, the program looks after itself, and it is ready for a first-time user | [ADR 0024](adr/0024-the-advisor-keeps-the-routing-table.md), [0025](adr/0025-the-program-looks-after-itself.md), [0026](adr/0026-ready-for-a-first-time-user.md) |

## What may come next

- More agent CLIs as backends. A backend is one module behind one interface
  ([ADR 0011](adr/0011-backend-interface-and-dispatcher.md)).
- A package on PyPI.
- More languages in the GUI than English and Turkish ([ADR 0008](adr/0008-internationalization.md)).

Ideas and problems are welcome as [issues](https://github.com/PaxHadesTR/agi-maestro/issues).
