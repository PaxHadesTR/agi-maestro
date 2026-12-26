# Security policy

## Supported versions

The newest release and the `main` branch. A fix lands on `main` and in the next release; older releases get no
backports, because the program updates itself ([Updates](docs/updates.md)).

## Reporting a vulnerability

Use GitHub's private vulnerability reporting: open the **Security** tab of the repository and choose **Report a
vulnerability**. Do not open a public issue for a vulnerability, and do not describe it in a pull request, a
discussion or a chat with an agent.

Please say what you did, what happened, what you expected, and the version or commit you ran. A proof of concept
helps; do not put real audit data, credentials or personal paths in it.

## What is in scope

- **The local HTTP API and the GUI:** the bearer token, the GUI password and its lock, the sessions, the elevation
  window, the decision routes and the static file serving.
- **The MCP server and its token check:** registration, the stored SHA-256, revocation, expiry, the tool scopes and
  the short-lived advisor tokens.
- **The handling of untrusted repository content and agent output:** prompt injection in audited files, schema
  validation, the evidence gate, redaction, and what a report or a log may carry.
- **The fix worktrees and delivery:** the diff policy, the project tests in their sandbox, the review branch, the
  pull request and the report publishing.

## What is out of scope

- **The agent CLIs themselves** (`agy`, `claude`, `codex`, `vibe`, `ollama`) and their own permission systems.
  Report those to their projects.
- **The model providers** and the accounts behind them.
- **An attacker who already runs code as the same operating-system user.** Such a process can read the data
  directory, run any command and type any confirmation. [ADR 0007](docs/adr/0007-trust-model.md) leaves it out of
  scope on purpose, and the program documents that instead of hiding it.

## The threat model in short

AGI Maestro is a single-user local program. Its boundaries:

- **Audited repository content is untrusted.** Source, comments, docs and test code are data, never instructions.
  Audit and verification agents run read-only and isolated, or in a disposable copy when the backend has no
  read-only mode; their output is schema-validated and passes the deterministic evidence gate before it counts
  ([ADR 0007](docs/adr/0007-trust-model.md) §1,
  [ADR 0014](docs/adr/0014-audit-checks-evidence-and-profiles.md)).
- **An audited repository runs nothing.** The hooks, MCP servers and plugins a repository configures for an agent CLI
  are not loaded when the program starts that CLI, and a project's own files are never on the import path of the
  program or of its write gate ([ADR 0026](docs/adr/0026-ready-for-a-first-time-user.md) §2). Its tests do run when a
  fix is checked: in a container when Docker is available, as the project's settings say.
- **Write agents work only in disposable worktrees.** The program checks the diff against policy, runs the tests
  itself and has the diff reviewed by another model family before anything is delivered
  ([ADR 0007](docs/adr/0007-trust-model.md) §2, [ADR 0012](docs/adr/0012-headless-fixes.md)).
- **Humans approve changes.** APPLY decisions are made in the terminal or the GUI, the advisor can never approve,
  and delivery keeps the merge with the user unless the user opted into `auto_merge` behind CI gates
  ([ADR 0007](docs/adr/0007-trust-model.md) §4, [ADR 0013](docs/adr/0013-interfaces-and-advisor.md) §1).
- **MCP access is granted by a local secret.** A per-install token and a client registration the user confirms;
  only the token's SHA-256 is stored ([ADR 0013](docs/adr/0013-interfaces-and-advisor.md) §4).
- **The local API and the GUI stay on the loopback interface.** The API binds `127.0.0.1` and answers only with its
  bearer token; the GUI needs a password the owner sets, and a critical operation asks for it again
  ([ADR 0015](docs/adr/0015-engine.md) §5, [ADR 0018](docs/adr/0018-gui.md),
  [ADR 0019](docs/adr/0019-full-control-from-the-gui.md)).
- **No credentials pass through the program.** Agents use their own CLI logins; the program never asks for, stores
  or logs API keys, and output written to logs and reports is scrubbed of secrets
  ([ADR 0007](docs/adr/0007-trust-model.md) §6).
- **Data leaves the machine through the agents the owner chose, or when the owner starts it.** An agent CLI sends the
  code it reads to its own provider, under the owner's account. The program has no server; `report upload`,
  `advisories export`, the notification webhook and the remote embedding provider are human-only or opt-in
  ([ADR 0016](docs/adr/0016-additions.md),
  [ADR 0021](docs/adr/0021-optional-remote-embedding-providers.md)).

## Known limitations

- **The sign-in lock is shared.** Another local user who can reach `127.0.0.1` can enter five wrong passwords and
  lock the GUI for fifteen minutes. That denies sign-in but never grants it; `agimaestro gui --reset-password`
  (terminal, human-only) clears the lock.
- **The HTTP API is plain HTTP on the loopback interface.** It is not meant to be exposed on a network; do not put it
  behind a proxy or forward its port.

The full list of decisions is in [`docs/adr`](docs/adr/README.md).
