# ADR 0013: Interfaces and the advisor

Status: accepted (2026-11-29)

## Context

Phase 4 of the [roadmap](../roadmap.md) makes AGI Maestro usable from everywhere. Its gate: three different clients
work with full scopes, and the program is usable without opening any of them.

What exists:

- **CLI.** About 60 commands (`cli.py`), many of them with v1 names. Only two have `--json`, and exit codes are not
  documented.
- **MCP server** (`mcp_server.py`, stdio):
  - Its 15 tools still carry v1 names (`auditor_*`).
  - It has no caller authentication: any local process that starts it gets every tool. Human-only steps refuse
    inside the handlers (`auditor_authorize_execution` raises), not by caller.
  - ADR 0007 §5 promised a per-install token and a client registration that the user confirms.
- **Skills.** Five v1 skills are bundled under `prompts/` and installed into Antigravity
  (`project-auditor-orchestrator` and others).
- **The advisor** exists only as `[advisor] backend` in `config.toml`. ADR 0012 §7 added it so that escalation
  knows the advisor's vendor. ADR 0006 described an advisor that "reads and drafts decisions, but cannot approve".

Owner decisions:

- **2026-11-28:** "The advisor is the manager, like Claude in this conversation." The model the user picks when first
  opening the program plans, delegates to and manages the other agents, checks their work, and manages the computer
  and the projects.
- **2026-11-29, reach:** the advisor may use **the whole computer**, like Claude in this conversation. It runs
  commands and manages files, and asks the user before irreversible actions.
- **2026-11-29, initiative:** the advisor works **when the user asks**, and runs the **scheduled jobs the user set
  up**, such as the weekly audit. It reports the results. It does not start new work on its own initiative.

The reach decision goes further than ADR 0001 ("the program is the deterministic control plane") and ADR 0007 ("MCP
access is granted by a local secret"). §1 reconciles them.

## Decision

### 1. The advisor and the control plane

The advisor is an agent CLI that the program launches, with the program's own MCP server attached. Two kinds of
action are kept apart:

- **AGI Maestro's own operations go through the program's tools**, and the program's rules bind the advisor like any
  other caller:
  - audits, verification, repair, delivery, routing, discovery, model measurement and delegation to workers;
  - the hard policy;
  - the independence rules;
  - the eligibility table;
  - the diff policy, the tests and the cross-family review.
- **Everything else on the computer** goes through the advisor CLI's own tools: shell, files, other programs. The
  advisor CLI's own permission system governs them, as it does when the user runs that CLI directly. AGI Maestro adds
  no second permission layer for these, and it never lowers the CLI's permission mode. Interactive `chat` keeps the
  CLI's prompting mode, so irreversible actions ask the user.
- **Human approvals stay human**, whatever the advisor's reach:
  - routing approval, APPLY authorization, restore, project settings, MCP client registration and auto-approve
    switches;
  - they need an interactive terminal confirmation (or, later, the GUI);
  - the MCP tools refuse them for every caller, the advisor included;
  - a process the program started as the advisor carries `AGI_MAESTRO_ROLE=advisor`, and the human-only commands refuse
    to run under it.

  This does not defend against code running as the user that bypasses the program. ADR 0007 already leaves the
  same-user threat out of scope. It does guarantee that the advisor never approves through AGI Maestro.
- **The advisor's vendor** is never a regular worker. It writes fixes only as an escalation (ADR 0012 §7). The
  advisor's own quota is tracked apart from the worker pool.

### 2. Choosing the advisor

- **`agimaestro setup`** is the first-run wizard, run in an interactive terminal. It:
  1. discovers the agents (ADR 0011);
  2. measures the models;
  3. shows the advisor candidates;
  4. writes `[advisor] backend` and `[advisor] model` to `config.toml`.
- **`agimaestro advisor set`** changes the advisor later; **`advisor show`** shows it.
- **An advisor candidate** is an installed and logged-in backend whose CLI has an interactive mode and can attach an
  MCP server. Each backend declares this as a capability, never by name. A backend that can attach a server only
  through its own registration (not a per-launch flag) is set up through §4's registration.
- **Without an advisor**, everything else in the program works. Only `ask` and `chat` say that no advisor is set.

### 3. Talking to the advisor

- **`agimaestro chat`** starts the advisor CLI interactively in the current terminal. It attaches the AGI Maestro MCP
  server and the program's advisor instructions (bundled under `prompts/advisor/`, owned by the program). The CLI's
  own interface is the chat; AGI Maestro does not build a second one. The session id is recorded.
- **`agimaestro ask "<question>"`** runs one non-interactive turn and prints the answer (`--json` gives the structured
  result).
  - A one-shot turn cannot ask the user, so it runs with the CLI's non-interactive restrictions: AGI Maestro's tools
    plus reading files.
  - Work that needs the whole computer is done in `chat`.
  - The program stores the question, the answer and the tool calls.
- **Scheduled jobs:** the user sets them up (`schedule ...`). The scheduler runs each job itself. When an advisor is
  set, it then asks the advisor for a short report of the result, in `ask` mode.
- **Delegation tools:** the advisor manages the other agents through MCP tools. `agents_overview` shows the agents,
  their models, quota and eligibility. `delegate` sends a task to a worker:
  - read-only analysis on named files or a project goes through the dispatcher, ranked by the router;
  - a code change goes through the repair loop in a disposable worktree;
  - results come back with their attestation.

  The advisor chooses what to delegate; the router chooses the model, under the user's policy.

### 4. The MCP server: one server for every client

- **Client registration:** `agimaestro mcp register --client <name>` runs in an interactive terminal, and the user
  confirms it.
  - It creates a client record and a random token. Only the token's hash is stored.
  - It writes or prints the client's configuration: Antigravity's `mcp_config.json`, Claude Code's `claude mcp add`
    line, Codex's `config.toml` table, or a generic stdio command.
  - The token goes into the client's MCP environment as `AGI_MAESTRO_MCP_TOKEN`.
  - `mcp list` and `mcp revoke` manage the records. `chat` and `ask` give the advisor a short-lived token of their own.
- **Authentication:** the server reads the token once per stdio session and checks it against the stored hashes. A
  missing or revoked token gets no tools, only an error that names `mcp register`.
- **Scopes:** every registered client gets the same scopes (ADR 0007 §5): every tool except the human-only steps.
  Project-level opt-ins keep working as today, for example chat approval in `simple` approval mode.
- **Tool names:** the tools get the program's own names (`agimaestro_*`). The v1 names stay as deprecated aliases for
  one phase and are then removed.
- **Client instructions:** the five v1 skills are replaced by one set of instructions that the program owns. The
  server returns them as MCP `instructions`, and as a prompt where the client supports prompts. Nothing is copied into
  a client's skill folders. The v1 skills and their installer are removed.

### 5. A complete CLI

- **`--json` everywhere:** every command that prints a result accepts `--json` and prints one JSON document. Its keys
  are documented and kept stable within a major version.
- **Exit codes** are documented in `docs/cli.md`:

  | Code | Meaning |
  |---|---|
  | 0 | success |
  | 1 | error |
  | 2 | usage error (argparse) |
  | 3 | waiting for a human (an approval or a decision is needed) |
  | 4 | refused by policy or a gate |
  | 5 | no eligible backend or model |
  | 6 | stale snapshot or conflicting state |

- **Missing commands:** an inventory lists what the MCP tools can do and the CLI cannot, and the reverse. Each gap is
  closed so that both surfaces cover the same operations. The v1 command names get program names; the old names
  stay as aliases for one phase.

### 6. Gate

- **Three different clients** use the MCP server with full scopes: Antigravity, Claude Code and Codex, each
  registered through §4. In each, a client runs one audit, lists its findings and saves decisions. Each refuses the
  human-only steps.
- **The program works without any of them:**
  - `setup`;
  - an audit from the CLI;
  - `ask`, and `chat` with the chosen advisor;
  - a scheduled job, with the advisor's report.
- The result is recorded with the phase.

### 7. Order of work

1. This ADR.
2. CLI inventory: MCP versus CLI, `--json`, exit codes, v1 names.
3. MCP authentication: token, `mcp register`/`list`/`revoke`, client configuration writers.
4. MCP tool names, aliases and program-owned client instructions; the v1 skills removed.
5. CLI completeness: `--json`, exit codes, `docs/cli.md`, the missing commands.
6. The advisor: candidate capability, `setup`, `advisor set`/`show`, `ask`, the `AGI_MAESTRO_ROLE` guard.
7. `chat`, the delegation tools and the advisor report for scheduled jobs.
8. Gate run.

## Consequences

- The advisor can do on the computer what its CLI allows. AGI Maestro's own operations, and the human approvals,
  cannot be changed by it.
- An MCP client that is not registered gets nothing; today every local process gets every tool.
- The v1 names leave the user-facing surface: tools, commands and skills.
- ADR 0006's advisor ("reads and drafts decisions, but cannot approve") is superseded by §1-§3. Its "cannot approve"
  rule stays.
