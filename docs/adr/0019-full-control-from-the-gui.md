# ADR 0019: Full control from the GUI, the advisor's permission modes, and alerts

- **Status:** accepted (2026-12-15, by the owner); §3.1 and §3.3 amended by
  [ADR 0020](0020-waiting-cards-and-report-publishing.md)
- **Date:** 2026-12-15
- **Amends:** [ADR 0018](0018-gui.md) §2 (the screens), §3 (the never-over-HTTP list and what an in-scope agent can
  do), §4 (what the advisor panel may do) and "What is not decided here" (editing repository files from the GUI);
  [ADR 0013](0013-interfaces-and-advisor.md) §3 (the panel's one-shot turns run read-only).

## Context

Phase 8 put the program in a browser. The owner used it for a day and asked for three things:

1. **One place for what is wrong.** The weekly audit of 2026-12-14 failed in its verification step, and nothing in the
   GUI said so; a quota the program cannot read showed as "unknown" with no explanation. The owner wants every warning
   and error in one list, with what fixes it, and an advisor that guides the fix.
2. **Everything the terminal does, in the GUI.** ADR 0018 kept a list of operations off HTTP (downloads, installs,
   credentials, starting the repository's code, sending data off the machine) and offered only an allow-list of
   settings. The owner's words: the program exists to automate the work; the terminal's settings must be reachable from
   the GUI, and the important ones must ask for the GUI password.
3. **An advisor that can act.** The panel's advisor reads, starts an audit, cancels a job and proposes decisions; it
   cannot run a command or edit a file. The owner wants a permission setting like Claude Code's: manual (ask before
   acting) and automatic modes, chosen by the owner.

An inventory of the command line (every command and `config.toml` group, against what the GUI offers) is the input of
this ADR; §2.6 places every group of it.

### What stays true from ADR 0018

- The GUI password is what proves the owner is present. It is asked at sign-in and again for a critical operation.
- An agent without shell access (one that drives the browser, or uses MCP or the bearer token) cannot do a Critical
  operation, answer a permission card, or start an acting advisor turn without the password (§2.2, §3.3). The bearer
  token alone never reaches a GUI operation route.
- A same-user agent with shell access is out of scope (ADR 0007). An advisor the owner moves out of Read (§3) has the
  owner's shell, and from then on nothing the program does can bound it (§3.5).

## Decision

### 1. Alerts

A bell in the header of every screen, a full-page list (`/ui/alerts`, in the left menu) and a card on the Overview list
the program's warnings and errors. Each alert has a code, a severity (`error`, `warning`, `info`), a subject (a job, a
run, a project, a quota pool, the Engine, a tool, the advisor, a notification channel), the facts the program recorded
(scrubbed as `jobs show` scrubs them), and a remedy: what fixes it in plain words, the screen where the owner acts, and,
when the fix is a terminal command, that command.

- The list is built by one function from the program's own builders (`GET /api/v1/alerts`, a read), and the same
  document is the read-only MCP tool `agimaestro_alerts`, in the read scope of every registered client and on the panel
  token's allow-list.
- "Ask the advisor" on an alert opens the panel with a prepared question; the advisor reads the alert, explains the
  cause and guides the fix: a GUI operation is proposed as a card, a terminal step is named exactly, and a fix that did
  not happen is never reported as done.
- Hiding an alert is a Routine operation (§2.1). A hidden alert whose facts change comes back, because its id carries
  the job, run or pool.
- Each quota pool names its provider and the CLI it goes through, so the "Claude and GPT models" of Antigravity read as
  billed to the Google account's Antigravity quota.

### 2. Full control from the GUI

Every command and setting of the terminal gets a GUI route, with the exceptions of §2.5. Each runs the terminal
command's own code path, as ADR 0018 §3 requires for decisions.

**2.1 Classes.** Every operation belongs to one class; the class decides what the GUI asks.

| Class | The rule | The GUI asks |
|---|---|---|
| **Read** | shows something | the session |
| **Routine** | starts bounded work the program already lets the bearer token start, or acts on a job or on the GUI itself: start an audit, run a schedule now (it is an audit), cancel or resume a job, recover a verification, a backup, an integrity check, pruning, a test notification to a channel already configured, hiding an alert, signing out everywhere | the session and a confirmation |
| **Critical** | changes durable configuration, spends model quota beyond one audit's bounded budget, or stops the program: every setting (all of `config.toml`, the project settings, a schedule's cron and on/off, the APPLY auto-approval policy, routing and budgets, the advisor's backend, model, permission mode and workspace), registering or removing a project, the first-run setup, every decision ADR 0018 made critical, every quota-spending model operation (`models measure`, `sync`, `setup`, `probe`, `research`, `evidence`, `replan-remediations`), starting an approved execution, stopping or restarting the Engine | the session, a confirmation that shows exactly what will happen, and the GUI password |
| **Off-machine and install** | downloads, installs, registers the program into another program, starts the repository's code, or sends data off the machine: `tools pull`, `embeddings set`, `engine install` and `uninstall`, `mcp register` and `revoke`, `context set`, `remove` and `check`, runtime log sources and their exposure, `bench run`, `report upload`, `advisories export`, the webhook (set, remove), the API token's rotation | as Critical, and the confirmation names what is downloaded (source, size, pinned hash), what is installed or registered and where, what code starts, or what leaves the machine and to whom |

Stopping the Engine stops the GUI too (it is served by the Engine), and a restart signs every session out (sessions
live in the Engine's memory); the confirmation says so. Stop is offered with a plain statement that the program comes
back only from the terminal or the desktop shortcut.

**2.2 The elevation window.** A correct GUI password, at sign-in or at any Critical operation, opens a window of 10
minutes for this session in which permission cards (§3.3) can be answered and acting advisor turns started without
asking again. Critical and Off-machine operations always ask, window or not. The window ends at sign-out, at the lock
of ADR 0018 §3, and when the session ends.

**2.3 Settings.** The Settings screen offers every `config.toml` table, with a form for each (structured editors for the
list-shaped ones: `[[rubrics]]`, `[[benchmarks]]`, `[[ui_flows]]`, `[profiles.*]`, `[policy]`, `[quota.reserve.*]`,
`[budget.*.*]`). It writes through the single-key, read-back-checked editor of phase 8 (one key per commit; a
list-shaped table is one key). ADR 0018's bound (never a credential, a path or a network endpoint) is lifted: a path or
an endpoint is a Critical setting; a credential is an Off-machine operation.

**2.4 Never shown.** No GUI answer carries a secret: the API token, an MCP client's token, the webhook's address and
secret, the GUI password's hash. Setting one is allowed; reading it back is not. A webhook is identified in every
answer and confirmation by its scheme and host only (`https://hooks.example.com`), never its path, query or secret; the
confirmation of setting one shows that host, which is what leaves the machine's control.

**2.5 What stays in the terminal.**

- `agimaestro gui --reset-password`: the way back when the password is forgotten cannot sit behind the password.
- The first password itself (set on the first visit, as today).
- The internal commands (`mcp-serve`, `_launch`, `_job`, `deliver`, `execution step`, `execution finalize`,
  `publish-report`, `submit-verification`, `finalize-verified-report`, `verifier-worker`, `dispatch`), which are the
  program's own steps, not operations an owner runs.

**2.6 Where every command group goes.**

| Command group | Class |
|---|---|
| `status`, `findings`, `context` (show), `jobs list/show`, `schedule list`, `usage`, `budget show`, `agents`, `models overview/measurements/progress/proposal show`, `advisor show`, `notify list`, `notify webhook show`, `mcp list`, `runtime list`, `embeddings show`, `learning rules`, `rubrics show`, `suppressions show`, `bench list`, `tools status`, `apply-policy show/check`, `quality-report`, `advisories list`, `verifier-status`, `report export`, `generate-report`, `generate-verification-prompt`, `verification-context`, `model-route`, `model-status`, `model-attest`, `discover-projects` | Read |
| `audit-now`, `scheduled-audit`, `schedule run-now`, `weekly`, `jobs cancel`, `jobs resume`, `recover-verification`, `recover`, `backup`, `verify-backup`, `integrity-check`, `maintenance prune`, `notify test`, `runtime pull`, `gui --logout-all`, hiding an alert | Routine |
| `init`, `import-v1`, `setup`, `register` (and removing a project), `schedule set/enable/disable`, `project-settings set`, `apply-policy set/remove`, `advisor set` and the permission mode and workspace, every `config.toml` table, `models sync/evidence/setup/measure/probe/research/propose/proposal create`, `model-dispatch`, `replan-remediations`, `execute-approved` (start), `engine start/stop/restart`, and the decisions of ADR 0018 | Critical |
| `tools pull`, `embeddings set`, `engine install/uninstall`, `mcp register/revoke` (and `register-mcp`), `context set/remove/check`, `runtime add/remove/exposure`, `bench run`, `report upload`, `advisories export`, `notify webhook set/remove`, `engine rotate-token` | Off-machine and install |
| `gui --reset-password`, the internal commands of §2.5 | stay in the terminal |

**2.7 Where the routes live.** Operations under `/ui/api/ops/<group>/...` and permission cards under
`/ui/api/advisor/permissions/...`, beside ADR 0018's `/ui/api/decisions/...`: a GUI session only, the exact
same-origin `Origin` plus `X-AGI-Maestro: 1` on every non-GET, never under `/api/v1` (whose unlisted paths stay `404`).
A Critical or Off-machine operation uses ADR 0018's preview and commit (the server builds what will happen, the commit
recomputes it, `state_changed` when it moved).

### 3. The advisor's permission modes

**3.1 The modes.** The owner chooses how much the panel's advisor may do on the computer, in Settings, as a Critical
setting (`[advisor] permission_mode`). The modes follow the Claude CLI's own; a mode the installed CLI does not offer
is not offered.

| Mode | The advisor may | Asks the owner |
|---|---|---|
| **Read** (default) | read files, use the program's read tools, start an audit, cancel a job, propose decisions (today's panel) | never |
| **Manual** | also run commands and edit files | before every command and every edit, with a card |
| **Auto edits** | also edit files without asking | before every command, with a card |
| **Auto** | act where the CLI's own automatic mode judges it safe | with a card whenever the CLI would ask |
| **Full** | everything, without asking | never |

**3.2 The workspace.** In every mode but Read the advisor works only in the folders the owner lists (`[advisor]
workspace`, a Critical setting; empty by default, so an acting mode needs the owner to name its folders first). The CLI
runs with a working directory the program owns (inside the data directory) and gets the listed folders as its only
extra directories. A listed folder's own agent configuration is never loaded: no project or local settings, hooks,
plugins or instruction files of any listed folder or repository (the CLI's `--setting-sources`, `--bare` or equivalent;
a CLI that cannot guarantee this runs only in Read). Repository folders may be listed; ADR 0018's "editing repository
files from the GUI is not decided here" is decided: the owner may let the advisor edit them, by listing them.

**3.3 Permission cards.** A panel turn in Manual, Auto edits or Auto starts the CLI with that permission mode and a
permission tool of the program (`--permission-prompt-tool`), which only the CLI itself calls:

- The tool exists only for the panel turn's own short-lived token, bound to that turn, and is on the CLI's denied list
  for the model (`--disallowedTools`), so the advisor can never call it to plant or answer a card. Any other client or
  token calling it is refused.
- The tool records the request (the turn, the tool the CLI wants, the exact command or the file and the change, a
  nonce) in the database and waits. The panel shows it as a card naming the turn it belongs to; the owner allows it
  once, allows it for the rest of this turn, or denies it. Answering needs the elevation window (§2.2) or the password.
- A card is answered once: a second answer (another tab, a replay) is `409`. No answer in 10 minutes is a denial.
  Stopping the turn, its end, or an Engine restart denies every waiting card. Every request and its answer is recorded
  with the turn.

**3.4 Starting an acting turn.** Starting a panel turn in any mode but Read needs the elevation window or the password,
because in Auto and Full a turn acts without a card.

**3.5 What no mode changes, and what an acting mode gives away.** The advisor's token never reaches a GUI decision or
operation route; a decision stays the owner's, proposed as a card; repository text stays untrusted. But in any mode but
Read the advisor runs commands as the owner, and a command can do what the owner can: unset `AGI_MAESTRO_ROLE`, edit
`config.toml`, the database or the password's hash file. From the first allowed command the program's own guards bind
the advisor only as far as the owner's cards do. In Auto and Full there are no cards for what the CLI judges safe or for
anything, so a repository text that steers the advisor can make it act. The Settings screen says this next to each
acting mode, and Read stays the default.

**3.6 Backends.** The Claude CLI offers every mode. The Codex CLI has no permission tool: it offers Read and Full only
(its sandbox modes map to them). Vibe and agy still cannot run a panel turn (ADR 0018 §4).

### 4. What an in-scope agent can do now

An agent without shell access, in a browser session the owner signed in:

- Without the elevation window: read, and do Routine operations (start an audit, cancel a job, take a backup, hide an
  alert). It cannot do a Critical or Off-machine operation, answer a card, or start an acting turn.
- During the owner's elevation window: also answer permission cards and start acting turns, which in Auto and Full is
  code execution as the owner. The window is 10 minutes, belongs to one session, and ends at sign-out.
- If it watches the owner type the password, it learns it, as in ADR 0018.

### 5. What the gate checks

- Alerts: each code from real data, the remedy screen and command, "ask the advisor", hiding and coming back.
- Every row of §2.6 has a GUI route of its class or is in §2.5; every Critical and Off-machine operation refuses without
  the password and with a wrong one; Routine ones refuse without the session; no answer carries a secret; the webhook
  shows only its host.
- The elevation window opens, expires after 10 minutes and ends at sign-out.
- Each permission mode with the real Claude CLI: Read refuses a command; Manual shows a card and runs only what the
  owner allowed; a denied, unanswered, replayed or second-tab answer runs nothing; the advisor cannot call the
  permission tool; Auto edits edits without a card and asks for a command; the CLI sees only the listed folders and
  loads no configuration from them (a planted hook and settings file in a listed repository do nothing); an acting turn
  needs the window; the advisor still cannot reach a decision route in any mode.

## Order of the pull requests

1. This ADR.
2. Alerts (server and GUI).
3. The operation framework (classes, `/ui/api/ops/`, the elevation window) and the Routine operations.
4. Settings: every `config.toml` table, schedules, projects, the APPLY auto-approval policy, the advisor's backend and
   model.
5. The quota-spending model operations and Engine control.
6. The Off-machine and install operations (each family in its own pull request).
7. The advisor's workspace, permission modes and permission cards.
8. The gate.

## Consequences

- The terminal is no longer needed after the first password. The password carries more weight, so the Settings screen
  recommends a long passphrase, and the lock of ADR 0018 §3 still applies to every Critical operation and card answer.
- ADR 0018's never-over-HTTP list shrinks to §2.5. The threat it answered (an agent without shell access) is answered
  by the password for every operation it covered.
- The advisor can become an agent that acts on the computer. The owner decides how far, mode by mode, and can return it
  to Read at any time.
