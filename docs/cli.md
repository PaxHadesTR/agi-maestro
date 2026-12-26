# The command line

`agimaestro <command>` (or `python -m agi_maestro <command>`) is the program's own interface: it needs no AI client
and no API key. This page documents the two contracts a script depends on, the exit codes and `--json`, and lists
the command groups. Every command's options are in `agimaestro <command> --help`.

The decisions behind this page are [ADR 0013](adr/0013-interfaces-and-advisor.md) §5.

## Exit codes

| Code | Meaning | Example |
|---|---|---|
| 0 | success | `agimaestro status` |
| 1 | error | `agimaestro audit-now --project svc` when the pipeline ends `PRIMARY_FAILED` |
| 2 | usage error (a bad command line) | `agimaestro audit-now --project svc --checks +SEC-NOPE` |
| 3 | waiting for a human (an approval or a decision is needed) | `agimaestro approve --project svc` without a terminal |
| 4 | refused by policy or a gate | `agimaestro schedule install`, `agimaestro engine install` when the data directory is redirected, `agimaestro gui --no-start` when the Engine is not running, or a dispatch the per-job budget refused (`BUDGET_EXHAUSTED`) |
| 5 | no eligible backend or model | `agimaestro model-dispatch --task ROUTINE_VERIFICATION --prompt p` with no eligible candidate |
| 6 | stale snapshot or conflicting state | `agimaestro execute-approved --project svc --approval-token T` after the repository moved on |
| 130 | the user stopped an interactive command (Ctrl+C) | `agimaestro setup` interrupted between two steps: it prints what is already saved |

The numbers live in one place, `src/agi_maestro/cli_exit.py`, with the exceptions that carry them: `NeedsHuman` (3),
`Refused` (4), `NoBackend` (5) and `StaleState` (6). `run()` maps every exception to its code, a `PermissionError`
from a policy check to 4, and anything else to 1.

- **1 is a failed run or a plain error.** A pipeline that ends `PRIMARY_FAILED`, and also a command that cannot
  start at all: `audit-now --project <unknown>` refuses before the catalogue sync with one line that lists the
  registered keys, instead of a pipeline summary carrying `RuntimeError: Project not found or disabled` inside it.
- **2 is a bad command line.** The parser reports an invalid option combination itself; a command reports a
  `--checks` spec the catalog cannot honour (an unknown check id, `+` on a check no agent can run and the program
  does not run, or `+` on an enrichment) and an unknown `--profile` the same way, before anything starts
  (ADR 0014 §5, ADR 0017 §4).
- **3 means a human must act.** The command needs an interactive terminal, the confirmation was not given, or the
  process runs as the advisor (see below).
- **4 means a gate said no.** The auto-approval policy does not cover the decisions, a proposal names a model the
  policy or the snapshot does not allow, the data directory is redirected, or the per-job budget refused a dispatch
  (see [Budgets](#budgets)).
- **5 means the router found nothing to run.** No eligible backend or model is left for the task.
- **6 means the state moved.** The repository snapshot, the audit run's status or the routing table no longer
  matches what the command was about to act on.

## `--json`

Every command accepts `--json`, and prints **exactly one JSON document on stdout**. A command that always prints
JSON accepts the flag as a no-op, so a script can pass it everywhere.

- **Progress and prompts go to stderr.** Under `--json`, stdout carries the document and nothing else.
- **The interactive confirmation stays on the terminal.** It is never answered by a flag.
- **An error is one document too:** `{"error": "<message>", "exit_code": N}`, with the same `N` the process exits
  with. Without `--json` the error is one redacted line on stderr. A command that already printed its result and
  then exits non-zero (for example `models sync` with a `STALE` table) keeps that one document on stdout and puts
  the error line on stderr.
- **The keys are stable within a major version.** A command that writes a file prints `{"path": ...}`; a command
  that generates text prints it under a key (`{"report": ...}`, `{"prompt": ...}`).
- **Without `--json`, a document is printed in words.** `quality-report`, `findings`, `findings show`,
  `apply-policy show|check`, `project-settings show`, `model-route`, `model-status`, `models evidence --show`,
  `models measurements`, `models proposal show`, `models pins`, `schedule list|status`, `verifier-status`,
  `integrity-check`, `backup`, `verify-backup`, `recover` and `audit-now` print a few aligned lines: what matters,
  then the next command. The formatters are `src/agi_maestro/cli_text.py`, so every one of them ends with a `Next:`
  line and none of them reads the database itself. The document is unchanged: `--json` prints exactly what it printed
  before, and the MCP tools, the HTTP API and the GUI read the same builders, never these strings.
- **`status --json` prints the document `agimaestro_get_status` returns**, and `findings`, `context`,
  `execution step`, `execution finalize` and `execute-approved` call the same functions as their MCP tools, so the
  two surfaces cannot drift.

```
agimaestro status --json | jq '.projects[].project_key'
agimaestro findings --project svc --status VERIFIED --json | jq '.findings[].finding_id'
```

### A key the program can know

`--project` used to be required by almost every project command. It now has a default, resolved in this order:

1. **the registered project whose repository contains the current directory**, so a command run inside a repository
   needs no key (the deepest repository answers a nested checkout);
2. **the only registered (enabled) project**, which is what a fresh installation has;
3. otherwise a usage error (**2**) that lists the registered keys and says to pass `--project`. Nothing is guessed.

When the project was chosen for the user the command says so on stderr (`Project: <key>`), never on stdout: with
`--json` stdout still carries exactly one document. A command that changes something still shows the project in its
typed confirmation. A disabled project is never chosen, and the commands where a missing `--project` already means
"every project" (`status`, `recover`, `apply-policy show`, `bench list`, `context show`, `learning rules`,
`verifier-status`, ...) keep that meaning. The hidden plumbing commands (`_launch`, `_job`, `_restart`, `deliver`)
keep every option they declare required.

`--run-id` (`--run`) has the same idea for the read-only commands whose answer is "the latest run". `generate-report`,
`report export` and `apply-policy check` take the project's latest report waiting for review, which is
`project_settings.resolve_run_id`'s answer; `generate-verification-prompt` and `verification-context` take the
project's newest run whose second-pass verification is still open (`PENDING`, `DISPATCHING`, `RUNNING`,
`EVIDENCE_VALIDATION`), and a project with none is a usage error (**2**) that says so. The command says which run it
acted on, on stderr (`Run: <id>`). A command that approves, executes, submits, recovers or publishes keeps its run
explicit: guessing there would act on the wrong run.

`findings` without `--project` follows the same rule.

## Command groups

`agimaestro` with no arguments is not an error: it prints the version, the Engine's state, the advisor, how many
projects are registered, what waits for the user (reports to review, Engine jobs that need attention, a proposal to
approve) and the next useful command, and exits **0**. It creates and migrates nothing, because describing an
installation must not change it: with no database it says the program is not set up yet and names `agimaestro setup`,
and a database an older release wrote is read for whatever it can still answer, with a line that says the next
command updates it. `agimaestro --version` prints the version. `agimaestro --help` groups the same commands by what the user is
trying to do (start here, audits and findings, fixes, models and the advisor, the engine, upkeep, integrations) and
hides the internal ones; its usage line names no command. A command name that matches nothing gets the closest one
(`did you mean 'audit-now'?`) and exit **2**, instead of a list of sixty names.

| Group | What it does |
|---|---|
| `init`, `import-v1` | Create the database, or copy a v1 database into it |
| `register`, `discover-projects`, `status`, `context` | Projects: register a repository, discover Antigravity projects, show status, show one project's context |
| `context set\|show\|remove\|check` | The runtime context (ADR 0017 §1): declare how the application starts (human-only), show it, remove it (human-only), start it once in the sandbox and tear it down (human-only) |
| `bench list` | The benchmarks and UI flows (ADR 0017 §3): the declarations of both sources, the refused entries, the repository's approval state and the latest measurements (read-only) |
| `bench run` | Measure the declared benchmarks in the sandbox (human-only: interactive terminal and typed confirmation) |
| `scheduled-audit`, `audit-now`, `schedule list\|set\|enable\|disable\|run-now\|status\|uninstall`, `weekly`, `deliver` | The audit pipeline and its schedules |
| `dispatch`, `publish-report`, `generate-report` | One audit step at a time: dispatch the primary audit, submit its findings, render the report |
| `report export\|upload` | The run's report as a SARIF 2.1.0 document: write it, or upload it to GitHub code scanning (human-only) |
| `findings`, `findings show`, `findings unmerge`, `save-decisions`, `approve` (`authorize-execution`) | Review: list findings and decisions, show one finding with its file and line, split a merge back into its sources (human-only), save decisions, authorize the fixes |
| `advisories list\|export` | The advisories (E4): list the open ones, and open a GitHub issue per chosen advisory on the user's request |
| `rubrics show\|approve\|revoke` | The project rules (rubrics): show the user's and the repository's, approve the repository's `.agimaestro.toml`, or revoke that approval |
| `suppressions show\|approve\|revoke` | The repository suppression files (`.gitleaksignore`, `.semgrepignore`, ruff per-file ignores): show them, approve or revoke that approval |
| `tools status\|pull` | Deterministic audit tools: inspect pinned image presence, holder containers and `PATH` binaries, or pull missing pinned images |
| `engine run\|start\|stop\|status\|install\|uninstall\|rotate-token` | The Engine: run it in the foreground, start it in the background, stop it, show its status and the queue, register it at login, remove that registration, replace the local HTTP API's token |
| `jobs list\|show\|cancel\|resume` | The Engine's job queue: list jobs, show one (with the command a `NEEDS_ATTENTION` job asks for), cancel one, requeue one whose reason the user cleared |
| `gui` | The GUI (ADR 0018 §1): open it in the default browser, end every session (`--logout-all`), or reset the password from the terminal (`--reset-password`, human-only) |
| `upkeep`, `update` | The program looks after itself (ADR 0025 §5-§6): what it repaired and tuned by itself, and a newer version of the program |
| `tray` | Show the notification-area icon (ADR 0022, ADR 0026 §8) and return: the Engine starts it automatically on Windows, and this command brings it back if you quit it. Refuses on Linux and macOS (exit 4) |
| `notify test\|list`, `notify webhook set\|show\|remove` | Notifications: send a test, list the outbox with its channel states, and set, show (masked) or remove the webhook |
| `maintenance prune` | Retention: apply the `[retention]` limits now, or list what they would delete with `--dry-run` |
| `usage` | The usage and quota dashboard: the requests, tokens and cost of a period, grouped, and each quota window's latest reading and forecast (ADR 0016 §2) |
| `verifier-worker [--background]`, `verifier-status`, `generate-verification-prompt`, `verification-context`, `submit-verification`, `finalize-verified-report`, `recover-verification`, `replan-remediations`, `quality-report` | Second-pass verification and its quality metrics (`--background` enqueues the `verification` Engine job) |
| `execute-approved [--background]`, `execution step\|finalize` | Isolated worktree execution: start it (in the foreground, or as an Engine job with `--background`), step through its findings, finalize it |
| `project-settings show\|set`, `apply-policy show\|check\|set\|remove` | Per-project settings and the optional APPLY auto-approval policy |
| `recover`, `backup`, `restore`, `verify-backup`, `integrity-check` | Recovery, backups, restoring a backup over the live database, and database integrity |
| `mcp register\|list\|revoke`, `register-mcp`, `mcp-serve` | MCP clients and the MCP server |
| `setup [--yes]`, `advisor show\|set`, `ask`, `chat` | The first start in one command, and the advisor: choose it, show it, ask it one question, and talk to it (ADR 0013 §2-§3) |
| `agents`, `models sync\|evidence\|setup\|measure\|measurements\|propose\|proposal\|pins\|pin\|unpin\|deactivate\|restore\|auto-approve\|probe\|check\|research\|overview\|progress` | Agent discovery, the model catalogue, the routing table and its pins |
| `model-route`, `model-status`, `model-dispatch`, `model-attest` | The deterministic model router |
| `embeddings set\|show`, `embeddings provider add\|remove` | Embedding-based matching: answer the one question about the provider, show the stored choice, or add and remove the remote provider the owner configured (ADR 0016 §4, ADR 0021 §2) |
| `learning rules\|undo\|disable\|enable` | Learning from decisions: show the rules, their tombstones and the repair routing table, undo one rule, or turn the automatic suppression off and back on (ADR 0016 §5) |

`tray` needs the Windows notification area (`Shell_NotifyIconW`). On Linux and macOS it prints "unsupported on this
platform", installs nothing, and exits **4** (ADR 0022 §1). Under `AGI_MAESTRO_ROLE=advisor` it exits **3** because it
is a desktop UI. On Windows the Engine starts the icon automatically when it starts (turn it off with
`[tray] enabled = false`); `agimaestro tray` shows the icon again and returns, even when `[tray] enabled = false`.
One tray process runs per user (`locks/tray.lock`, `tray.json`, `tray.stop`), and its Start, Stop and Restart call
`runner.ensure_engine`, `runner.stop_engine` and `runner.restart_engine`. A single left click opens the GUI and starts
the Engine first when it is stopped. Right click opens the menu.

## Human-only commands

These commands need an interactive terminal, show what they will do, and ask for a confirmation. They exit 3
without a terminal, and they refuse to run at all when the process carries `AGI_MAESTRO_ROLE=advisor` (ADR 0013 §1):
the advisor may use the whole computer through its own CLI, but it never approves through AGI Maestro.

| Command | Why it is human-only |
|---|---|
| `approve`, `authorize-execution` | It authorizes the execution of fixes; an agent must never authorize its own work |
| `project-settings set` | The test command runs after every fix, and the reserve setting widens routing |
| `apply-policy set`, `apply-policy remove` | It decides which fixes are approved without a human |
| `models proposal approve`, `models proposal reject` | It activates a routing table |
| `models deactivate`, `models restore` | It stops or restores every audit of the host |
| `models auto-approve on\|off` | It turns automatic activation of proposals on or off |
| `models pin`, `models unpin` | They write `[routing.pins]`, which decides what every proposal puts first |
| `mcp register` (`register-mcp`) | It issues a token and writes a client's MCP configuration |
| `setup` | It chooses the advisor and writes `[advisor]` to `config.toml`, registers a project, registers the login entry and starts the first audit; each of those is a change to the machine that only the owner may make, and the wizard holds the terminal for all of them |
| `advisor set` | It changes the advisor, which decides who manages the other agents |
| `advisories export` | It opens GitHub issues in the user's repository; an advisory is never exported automatically |
| `report upload` | It sends the run's findings to GitHub code scanning, outside the machine; an agent must never publish the audit's results |
| `rubrics approve` | It decides which repository content the audit trusts; a rubric may only add criteria, and the approval is pinned to the file's sha256 |
| `suppressions approve` | It decides which repository content the audit trusts; a suppression entry may only cover one scoped hit, and the approval is pinned to the files' shared sha256 |
| `tools pull` | It downloads container images from the network; pulling a tool image is always the user's decision, never automatic during an audit (the OSV vulnerability database download is separate; ADR 0014 §4) |
| `engine install` | It registers a persistent entry with the operating system (a Task Scheduler task, a systemd user unit, a launchd agent), so the Engine starts at every login; an agent must never make that change |
| `engine uninstall` | It removes that entry and stops the Engine, which is the same persistent change in reverse |
| `engine rotate-token` | It replaces the local HTTP API's bearer token, which hands out access to the API; an agent must never rotate the credential it would then use |
| `gui --reset-password` | It deletes the GUI password and ends every session, which is how the owner takes the credential back; an agent must never reset it |
| `notify webhook set` | It stores the notification webhook's address, which is a secret the user gives on purpose; an agent must never choose where the program sends data |
| `notify webhook remove` | It removes that secret, the same decision in reverse |
| `approve --exec <exec_id>` | It authorizes the rest of an interrupted execution; an agent must never authorize its own work |
| `jobs resume <job_id>` | The reason a job waits is the user's to clear (a raised budget limit, an answered question), so requeueing it is a human decision |
| `embeddings set`, `embeddings provider add`, `embeddings provider remove` | They answer the one question about the data's safety — whether a small local model may do the matching, or which remote provider may see a finding's text — and they hold or delete that provider's key. An agent must never answer them |
| `findings unmerge <finding_id>` | It splits a merge back into its sources, which changes what the report shows and what the repair loop rechecks |
| `learning undo <rule_id>` | It reopens the findings a learning rule suppressed and tombstones the pattern, which changes what the report shows and what the repair loop rechecks |
| `learning disable`, `learning enable` | It decides whether the program suppresses findings on its own; an agent must never widen or narrow what the user sees |
| `context check` | It starts the repository's own code in the sandbox, which is the owner's decision; the typed confirmation is the consent, and an agent must never run the application on its own |
| `context set` | It declares how the repository's application starts, pinned to the compose file's hash and the image IDs; the declaration is the owner's consent to run that code |
| `context remove` | It deletes that declaration, so the UI flows and the runtime checks stop running until a new one is declared |
| `runtime add` | It configures what the program reads from the application's logs; a `command:` source runs on this computer at every pull |
| `runtime remove` | It stops reading a source the owner configured |
| `runtime exposure` | It decides whether the application's scrubbed log templates may reach a model, which is the end users' data leaving the machine |
| `bench run` | It runs the repository's own code in the sandbox and measures it; the typed confirmation is the consent |
| `restore` | It replaces the whole database with an older copy and moves the current file aside; which record the installation keeps is the owner's decision, never an agent's |
| `update` | It installs new code from the internet and replaces the program the Engine and the GUI run from; `[update] mode` says it is the owner's decision, and an agent must never make it |
| `update mode auto` | It lets the program install a newer version by itself, without asking; the typed confirmation is the consent |

`mcp register --client <kind> [--name N]` defaults the client record's name to `<kind>` (`--name` overrides only the
record name, e.g. for two Codex homes) and always writes the server entry as `agi-maestro` in the client's
configuration. `mcp revoke --client <name> [--remove-config]` is deliberately **not** human-only: cutting a client off
only narrows access, so a script may do it; `--remove-config` also removes the `agi-maestro` entry from that client's
configuration. The work each of them does after its confirmation is one shared function — `cli.mcp_registration_plan`
and `cli.register_mcp_client` for `register`, `cli.revoke_mcp_client` for `revoke` — which the GUI's `mcp.register` and
`mcp.revoke` families run too (ADR 0019 §2.1); the gate and the printing stay in the command.
`execute-approved` is not human-only either: it consumes an approval a human already gave, and it never approves in
a chat (`chat_approved` exists only on the MCP tool). It runs in the foreground by default; `--background` enqueues the
`execution` Engine job and prints its id, and that job resumes the execution after an interruption (see the `execution`
kind below). `rubrics revoke` and `suppressions revoke` are not human-only
either: they only narrow what the program uses, so a script may do them.

**The off-machine sends and the credentials.** `report upload`, `advisories export`, `notify webhook set`/`remove` and
`engine rotate-token` are human-only, and the work each of them does after its confirmation is one shared function
which the GUI's family of the same name runs too (ADR 0019 §2.1, §2.4): `sarif.upload_plan` and `sarif.upload_sarif`
for the upload, `advisories.export_plan` and `advisories.export_document` for the issues,
`notifications.write_webhook` and `notifications.remove_webhook_document` for the webhook, and
`engine.api.rotate_token_document` for the token. The gate, the printed plan and the typed confirmation stay in the
command. The GUI's `report.upload`, `advisories.export`, `notify.webhook_set`, `notify.webhook_remove` and
`engine.rotate_token` families are `offmachine`: they need the session and the GUI password, and no answer of theirs
carries the webhook's address or the rotated token. `advisories export` labels every issue it opens with
`agimaestro`, `advisory` and the advisory's severity, and the confirmation names those labels before anything is
opened. Without `--repo` the repository is the project's own as `gh repo view` names it, with its host when it is not
github.com; a repository that does not have one of them yet gets it created (`gh label create`), and a label that cannot
be created is dropped so the advisory is never lost to it. An idempotent re-run whose advisories all already have an
issue makes no `gh` call at all: the plan answers `repository: null` without resolving the repository, exactly as the
command's own early return did.

## Registering a project

`register [--key K] [--path P] [--name N] [--project-id ID] [schedule options] [--no-schedule] [--json]` registers one
Git repository for auditing, and both of its arguments are optional:

- **`--path`** is the repository, or a folder inside it: the repository root is what is stored. Without it the
  repository of the current directory is used, and a directory that is not inside one is a refusal (exit **1**) naming
  `register --path <repository>`.
- **`--key`** is the project key, slugged the way it always was. Without it the folder's own name is used
  (`My App` is `my-app`), made unique against the registered projects (`app-2`, `app-3` ...) and always valid for
  `register`. A repository that is already registered keeps the key it has, so registering it again updates that
  project rather than making a second one.
- **A key another repository has is refused**, naming that project and a free key:
  `'app' is already the project at C:\x. Use --key app-2, or remove the other one.` The same key never moves a
  project to a new folder. A repository registered under another key is refused as well, because one folder is one
  project (`projects.repo_path` is unique): `This repository is already registered as 'first'. One folder is one
  project: use --key first to update it.`
- **The audit schedule exists at once.** `register` writes the project's `audit:<key>` row itself
  (`schedules.ensure_project_schedule`), so the project page counts one schedule right away instead of at the Engine's
  next sync. `--no-schedule` writes the row switched off (`enabled = 0`, user-owned), and every later sync leaves it
  off. Registering a project again without a schedule option keeps the switch as it is: a schedule that was turned
  off stays off.
- **The schedule is a time in words**, with the same options `schedule set` takes (see The schedules, below):
  `--daily`, `--weekdays`, `--weekly <mon,thu>`, `--monthly <1-31>` and `--at HH:MM` (default 04:00), or `--cron`
  for anything else. At most one of them: a new project that names none gets Monday 04:00 (`0 4 * * 1`), and
  registering again without a schedule option keeps the project's schedule. The words are what the answer and the
  document print first, with the expression next to them.

`--json` answers the document the MCP tool `agimaestro_register_project` returns (`project_key`, `display_name`,
`repo_path`, `project_id`, `schedule_cron`, `repo_fingerprint`, `health_status` and `weekly_audit`, whose text is the
schedule in words with its cron line after it). Registering a key that is only disabled re-enables it, and the same
repository or the same key is one row.

## Project settings

`project-settings show --project <key>` prints the project's settings as one JSON document, and
`project-settings set --project <key> [options]` changes them (human-only: an interactive terminal and a typed
confirmation, and the GUI's `project.settings` family runs the same `project_settings.set_settings`). The keys are:

| Key | Option | Meaning |
|---|---|---|
| `approval_mode` | `--approval-mode simple\|strict` | `simple`: the agent lists the APPLY findings in the chat and starts the fix after the user's yes. `strict`: a terminal approval is required |
| `delivery_mode` | `--delivery-mode local\|pull_request\|auto_merge` | `local` keeps the verified fix as a review branch; `pull_request` pushes it and opens a described PR; `auto_merge` also merges when every gate passes |
| `test_command` | `--test-command "<line>"` | The command the control plane runs in the worktree after a fix, split like a shell command line |
| `clear_test_command` | `--clear-test-command` | Detect the command from the repository again |
| `test_timeout_seconds` | `--test-timeout <seconds>` | 30–7200, default 600 |
| `test_isolation` | `--test-isolation auto\|process` | `auto` runs the tests in a container when Docker is reachable; `process` always as the user |
| `test_image` | `--test-image <ref>` | The Docker image the tests run in (an empty string clears it) |
| `allow_reserve_models` | `--allow-reserve-models true\|false` | Whether a verification may fall back to the discovery snapshot's `RESERVE` models |
| `fix_mode` | `--fix-mode headless\|chat` | `headless`: the repair loop fixes an approved execution; `chat`: the chat agent edits the worktree over MCP |
| `audit_profile` | `--audit-profile <name>` | The project's default audit profile (a built-in profile or one of `[profiles.<name>]`; an empty string clears it) |
| `report_publish` | `--report-publish off\|on` | `on`: after a run's report is final, the `report_publish` Engine job publishes it into the audited repository (ADR 0020 §6). Off by default: a report can carry sensitive information |
| `report_publish_path` | `--report-publish-path <path>` | The folder inside the repository the reports are written to: a relative POSIX path, no `..` and no leading `/` (default `reports/agi-maestro`) |
| `report_publish_branch` | `--report-publish-branch <name>` | The branch the reports live on: a valid git branch name (default `agi-maestro-reports`) |
| `embeddings_remote` | `--embeddings-remote allowed\|never` | `allowed` (default): a finding's redacted text may leave the machine for the remote embedding provider the owner configured; `never`: this project sends nothing and uses the local model, else the deterministic method (ADR 0021 §3) |

**Publishing a report.** With `report_publish = on`, a run whose report became final is published as
`<path>/<run_id>/review-report.md`, `<path>/<run_id>/findings.json` and an updated `<path>/README.md` listing the runs,
newest first. The index lists the runs published to that folder of that branch; a `README.md` there that the program did
not write is kept as it is, and the index is `<path>/AGI-MAESTRO-REPORTS.md` instead. Both files pass the program's redaction first — secrets, tokens, the owner's absolute paths and the
owner's user name are masked — and a file whose redaction fails is never published. The commit is built with git's
plumbing (`hash-object`, `mktree`, `commit-tree`) on top of `origin/<branch>` and pushed without force, so the owner's
working tree, index and `HEAD` are never touched; a rejected push fetches the branch again and rebuilds, up to three
times. The author is the repository's configured `user.name`/`user.email`. A push that fails parks the job with the
reason and raises the `report_publish_failed` alert, and the next run's job publishes every unpublished run of the
project. A run whose own files cannot be published (missing, unreadable, not JSON, or their redaction fails) is parked
alone: the other runs are still published. Turning publishing on is refused for a repository with no `origin` remote.
The setting is read when a run finishes, so turning it on later publishes only the runs that finish after
that. The GUI's `project.settings` preview names the repository's remote and its visibility, and a public repository
(or one whose visibility cannot be read) needs the second confirmation (`confirm_public: true`) before the commit.

## The configuration file

`config.toml` is the user's file (ADR 0004): the program reads it and never rewrites it, except for the two writers
that own one table each — `setup` and `advisor set` write `[advisor]` (`advisor_settings.write_advisor_table`), and the
GUI's Settings screen writes the tables below (`config_edit.set_key` for one key, `config_edit.set_table` for a whole
table). Both keep every other line and comment, keep the file's line endings and its permissions, write atomically,
and read the new text back with `paths.load_config` before they replace the file: a configuration the program cannot
read is never written.

**What the GUI may change.** Every table of `config.toml` the program reads, which is the same document
`GET /api/v1/settings` answers (ADR 0019 §2.3): `[engine]` (`max_jobs`, `max_quota_parks`, `api`), `[audit]`
(`default_profile`, `max_advisories`), `[limits]` (`audit_pass_seconds`, `verification_seconds`,
`repair_cycle_seconds`), `[learning]` (`auto_suppress`), `[notifications]` (`desktop`, `webhook`,
`min_severity`, `events`), `[maintenance]` (`osv_refresh`, `tools_check`), `[runtime]` (`keep_samples`,
`gone_after_days`, `watch_max_days`), the eight `[retention]` limits, `[ui]` (`keep_screenshots`), `[advisor]`
(`backend`, `model`, `weekly_report`, `permission_mode`, `workspace`), `[backends.<name>]` (`timeout_seconds`,
`max_turns`, `max_price_usd`),
`[benchmark]` (`lock_wait_seconds`), `[budget.<kind>.<pool>]` (`max_requests`, `max_tokens`, `max_cost_usd`),
`[discovery]` (`max_age_hours`), `[mcp]` (`apply`), `[policy]` (`never_worker`, `deny_families`, `deny_models`,
`free_plan`, `spillover_backends`, `min_relative_capacity`, `min_calls_per_window`), `[profiles.<name>]`,
`[quota.reserve.<pool>]`
(`percent`, `for`), `[repair]` (`max_attempts`,
`max_changed_files`, `max_diff_lines`, `escalate`, `repro_max_candidates`), `[upkeep]` (`enabled`), `[update]`
(`mode`), `[tray]` (`enabled`), `[[rubrics]]`,
`[[benchmarks]]` and `[[ui_flows]]`. A plain table is one `config.set` per key; an array of tables or a family of dotted tables is one
`config.set_table` for the whole table, with the value exactly as `GET /api/v1/settings` shows it. No credential is
in this file at all — the webhook's address and format are in `secrets.toml`, the Engine's token and the MCP
clients' tokens in the data directory, and the GUI password's hash in `gui-password.json` — so no answer can carry
one. A value is checked against the setting's type, bounds and choices and then by the program's own loader for the
table, before anything is written, and a change the program reads only at its next start says so: `engine.max_jobs`
and `engine.api` are read once, when the Engine starts, so they apply after a restart; the running Engine follows
`tray.enabled` within seconds; and every other setting is read each time it is used, so it applies to the next job.
`config.reset` removes the key so the built-in default
applies again.

**`[limits]` and the settings the program tunes.** `audit_pass_seconds` (default 900), `verification_seconds`
(default 1800) and `repair_cycle_seconds` (default 1800) are the time limits of the long model calls, which were
constants until [ADR 0025](adr/0025-the-program-looks-after-itself.md) §2. The table is strict like `[repair]`: an
unknown key, a value that is not a whole number and a value outside 60 seconds - 4 hours are refused with a reason,
and a file that cannot be read leaves the code's own constants in force rather than failing the run that is about to
start. Eight settings of one closed list may also be **learned**: those three limits, `engine.max_jobs`,
`engine.max_quota_parks`, `repair.max_attempts`, `benchmark.lock_wait_seconds` and the hour of an audit schedule the
owner did not change. The program writes them to `learned-settings.json` in the data directory, which
`paths.load_config` lays **under** `config.toml`: a value the owner wrote always wins, per key, and the program never
writes `config.toml` for this. Settings shows such a value with the source `learned`, its reason and its date, and
`config.reset` returns it to the built-in default and marks the program's own change undone, so the program does not
tune that key again. Reading `config.toml` for a write — `config.set`, `config.reset`, `advisor set`, the pins —
reads the file alone, so no learned value is ever written back as if the owner had chosen it.

**The commands whose logic moved.** `schedule set|enable|disable`, `register` (and disabling a project),
`apply-policy set|remove` and `advisor set` are the GUI's `schedule.set`, `schedule.enable`, `schedule.disable`,
`project.register`, `project.remove`, `apply_policy.set`, `apply_policy.remove` and `advisor.set`: the GUI runs the
same functions (`schedules.set_cron`, `schedules.set_enabled`, `cli.register_project`, `cli.disable_project`,
`apply_policy.merge_changes` with `set_policy` or `remove_policy`, and `advisor_settings.write_advisor_table`), so a
change made in either place leaves the same rows and the same file. The terminal keeps its own typed confirmation;
the GUI asks for its password instead. `project.remove` disables a project because the terminal has no command that
removes one: the row keeps its runs, its findings and its reports, and the Engine refuses to run its audit while
`enabled` is 0.

**`discover-projects` and `model-dispatch` from the GUI** ([ADR 0019](adr/0019-full-control-from-the-gui.md) §2.6).
`discover-projects` is a Read: `GET /ui/api/projects/discover` answers the same list this command prints
(`cli.discover_antigravity_projects()`), each item marked with the project already registered for its folders, and the
Projects screen's "Discover projects" action opens the existing `project.register` operation pre-filled with an
unregistered item's path — discovery itself decides nothing. `model-dispatch` is the Critical family
`models.dispatch`: the same arguments this command's flags build (the task type, the prompt, the severity, the intent,
the escalation and its reason, the timeout and an optional project), previewed with the routing decision the router
makes and committed with the GUI password, and the call runs as a `model_dispatch` Engine job instead of in the
request. The GUI names no `--cwd`: a project makes the dispatch run in that project's registered path, and no project
makes it run in no repository, which is this command's own default. The command itself is unchanged.

## Rubrics

A rubric is a project rule ("money is always a Decimal, never a float") attached to one or more catalog checks. It
adds criteria to those checks' prompt text and may only ever add: no rubric can disable a check, lower a severity,
suppress a path, skip verification or change a policy, and any key that would try is refused and reported.

- **The user's rubrics** are `[[rubrics]]` in `config.toml`: trusted, always used, optionally limited with
  `projects = ["key", ...]`. `id` is 1-64 characters of `[A-Za-z0-9_-]`, `checks` is a list of catalog check ids
  (empty or missing means `ARCH-RUBRIC`), and `text` is 1-2000 characters. At most 20 rubrics per source.
- **The repository's rubrics** are `.agimaestro.toml` at the root of the audited repository: repository content, so
  they are used only after `rubrics approve` pinned the file's sha256 on the project (migration 22). A changed file
  asks again. The file may also carry `enable_checks = ["PERF-HOTPATH"]`, which adds agent checks to the run as
  `+ID` does. It is at most 16 KB.
- **`rubrics show --project K [--json]`** prints both sources, the approval state (`approved`, `pending`, `changed`
  or `absent`) and every refused entry. **`rubrics approve --project K`** shows the parsed rubrics, the
  `enable_checks` list and every refused entry, then asks for the typed confirmation `approve rubrics K`.
  **`rubrics revoke --project K`** clears the hash.
- **MCP never approves.** `agimaestro_get_status` carries `repo_rubric: {"state": ..., "approve_command": ...}` per
  project, so a client can tell the user; there is no approval tool.
- **The run records them.** `dispatch` resolves the rubrics once, with the profile, and stores them inside
  `profile_json`, so `profile_hash` covers them. The report's Scope section lists the rubrics used, the repository
  state, the refused entries and the rubrics that were not applied (with the reason).

## Repository suppression files

A repository's suppression files keep a hit out of the repository's own tool run; AGI Maestro runs every tool with
those suppressions switched off, counts the hits they cover as *repository-suppressed*, and never lets one become a
finding it hides. Only *scoped* suppressions are ever honored, never a rule switched off for the whole repository,
and only after the user approved the files (ADR 0014 §4):

- **Approvable:** `.gitleaksignore` (one gitleaks fingerprint `file:rule:line` per line, optionally with a leading
  `commit:`), `.semgrepignore` (gitignore-style path patterns; a pattern covers a hit's path or anything under a
  directory it names), and ruff per-file ignores (`[tool.ruff.lint.per-file-ignores]` or
  `[tool.ruff.per-file-ignores]` in `pyproject.toml`; `[lint.per-file-ignores]` or `[per-file-ignores]` in
  `ruff.toml` / `.ruff.toml`; a code covers the rules that start with it, so `E` covers `E501`).
- **Not approvable:** `.gitleaks.toml` allowlists and the zizmor, actionlint, osv-scanner and Semgrep rule files.
  They stay ignored exactly as before, and `suppressions show` says why: they switch checks off repository-wide.
- **Refused entries:** a line that does not parse, a `.semgrepignore` negation (`!`) or `:include` line, and the
  global ruff settings (`ignore`, `extend-ignore`, `select`, `extend-select`, `exclude`, `extend-exclude`) are each
  reported and never honored. A file over 64 KB is not used and is reported, and at most 500 entries are honored in
  all.
- **`suppressions show --project K [--json]`** prints the files, their entries grouped by tool, the approval state
  (`approved`, `pending`, `changed` or `absent`), every refused entry and the not-approvable files.
  **`suppressions approve --project K`** shows the same, then asks for the typed confirmation
  `approve suppressions K`. **`suppressions revoke --project K`** clears the hash.
- **The approval is pinned by hash**, like a rubric: the hash covers the set of approvable files present
  (`projects.repo_suppression_hash`, migration 24), and a changed file asks again. Only an approved set's entries
  are used; a hit one covers behaves exactly like an inline-marked hit, and the report's Scope section splits the
  suppressed-hit counts by source ("repository-suppressed: 3 by inline markers, 2 by .gitleaksignore (approved)").
  A fix's recheck never reads the suppression files: adding a `.gitleaksignore` line for a hit is not a fix.
- **MCP never approves.** `agimaestro_get_status` carries `repo_suppressions: {"state": ..., "approve_command": ...}`
  per project, next to `repo_rubric`; there is no approval tool.

## Tools

- **`tools status [--json]`** prints the container runtime (or says there is none) and, for each tool in
  `tools.json`, its pinned image reference, whether the image is present locally, whether its holder container
  (`agimaestro-keep-<tool>`) exists and matches the pin (`holder=ok`, `holder=missing` or `holder=stale`), whether a
  `PATH` binary exists, and the mode a run would use (`container`, `path`, or `not available`). It downloads nothing
  and never pulls or runs an image; in `path` mode it does run the tool's own `--version` binary to report the version
  it answers (semgrep's environment switches its version check and metrics ping off, so that call never reaches the
  network).
- **`tools pull [--tool NAME ...] [--json]`** downloads missing pinned tool images by their `@sha256:` digest
  reference (`docker pull <image@digest>`). Present images are skipped, and only images listed in `tools.json` can be
  pulled. A plain pull skips an **optional** entry (ADR 0017 §2): the readiness probe `http-probe` is downloaded only
  when it is named with `--tool http-probe`, and the consent states its `approx_size_mb`. It requires an interactive
  terminal, refuses under `AGI_MAESTRO_ROLE=advisor` (exit 3), lists the images it will download with their size, and
  asks for the typed confirmation `pull N tool image(s)`. An audit run uses `--pull never` and never downloads a
  missing image. Every present pinned image then gets a never-started holder container
  (`docker create --name agimaestro-keep-<tool> --label agimaestro.keep=true --network none <image> keep`), so a host
  that prunes unused images keeps it (ADR 0016 §0). A holder left by an older pin is removed with `docker rm` and
  created again, and a holder that cannot be created is reported without failing the pull. The browser is the one
  exception: its holder mounts the site volume read-only, so `tools pull --tool playwright` creates it once the volume
  is ready (see below). `http-probe` is `container_only`: it never falls back to a `curl` on `PATH`, and
  `maintenance.tools_check` reports it missing only when an enabled project declared a runtime context. The selection
  and the download are two shared functions — `cli.tools_pull_plan` and `cli.pull_tool_images` — which the GUI's
  `tools.pull` family runs too, as a `tools_pull` Engine job (ADR 0019 §2.1); the gate, the printed plan and the typed
  confirmation stay in the command.

## The report as SARIF

`agimaestro report export --run <run_id> --format sarif [--include-advisories] [--out FILE]` writes the run's
findings as a [SARIF 2.1.0](sarif.md) document ([ADR 0016](adr/0016-additions.md) §1). It is read-only.

- **Without `--out`** it prints the document on stdout, so `--json` is a no-op and a pipe works:
  `agimaestro report export --run RUN-1 | jq '.runs[0].results | length'`.
- **With `--out FILE`** it writes the document there and prints `{"path": ...}` under `--json`, the path alone
  otherwise.
- **The defects (E1-E3) are always included**; `--include-advisories` adds the advisories (E4) as
  `kind: informational` results at `level: note`.
- **An unknown run is an error** (exit **1**).
- The MCP tool `agimaestro_export_report` and `GET /api/v1/reports/<run_id>/sarif` return the same document: all
  three build it with `sarif.build_sarif`.

`agimaestro report upload --run <run_id> [--repo [HOST/]OWNER/NAME]` sends that document to GitHub code scanning
through `gh`. It is human-only: an interactive terminal, the typed confirmation `upload sarif to <owner/name>`, and a
refusal under `AGI_MAESTRO_ROLE=advisor` (exit **3**). Before anything is sent it checks, and names every reason it
cannot upload (exit **4**):

- `gh` is installed and logged in, and the active account's login carries the `security_events` scope for the target
  host (`gh auth status --hostname <host>`; fix it with `gh auth refresh -s security_events`);
- the repository is public, or private with GitHub Advanced Security enabled (`gh api repos/<owner>/<name>`);
- the run records its commit sha (`audit_runs.base_commit`, else the snapshot's `base_commit_sha`) and its ref is
  known: `refs/heads/<branch>` of a branch of the project's repository that contains that commit — the default branch
  if it does, else the checked-out one, else the first that does. A commit no branch contains is refused.

The upload leaves out the results that carry `properties.scope = "repository"` — code scanning needs a location — and
prints how many it uploaded and how many it left out. The confirmation counts what is actually sent, not what the run
holds: `sarif.upload_plan` drops the repository-scope results exactly as `upload_sarif` does, and the prompt adds
`; N repository-scope result(s) stay local` when there are any, so a run whose findings all cite no location is
confirmed as "0 result(s)". `--repo` takes `owner/name` or `host/owner/name`; a host
reaches `gh` as `--hostname <host>`, never as part of the API path. It defaults to the project's GitHub repository,
read with `gh repo view --json nameWithOwner,url` (the URL names a GitHub Enterprise host), the way `advisories export`
reads it. Nothing is uploaded
automatically, and neither MCP nor the API can reach the upload. The pre-flight and the document's own facts are one
shared function, `sarif.upload_plan` — the repository and its visibility, the ref and the commit, the number of results
and rules, the files it names and the credential by name — and the upload itself is `sarif.upload_sarif`; the GUI's
`report.upload` family runs both (ADR 0019 §2.1), and the gate, the printed plan and the typed confirmation stay in
the command.

## The Engine and its job queue

The Engine is one background service per user ([ADR 0015](adr/0015-engine.md) §1, §2). It owns a job queue and runs
every job in its own child process, so a crashing or hanging job never takes the Engine down. It also owns the
schedules (§4), its own autostart entry (§9), the local HTTP API (§5), the notifications (§6, below), the
retention pass (§7, below) and the per-job budget (§8, below). This step adds the queue, the runner, the scheduler,
autostart, the API, the notifications, the retention pass and the budget.

- **`engine run`** runs the Engine in the foreground. One Engine runs per user: an exclusive lock on
  `locks/engine.lock` decides, and a second `engine run` exits **4** at once with a clear message. The Engine writes
  `engine.json` in the data directory (pid, process start time, version, start time, API port — null when the API is
  off), readable by the user only, and removes it when it exits.
- **`engine start`** returns the running Engine's info, and starts `agimaestro engine run` detached when nothing runs.
  It never starts a second Engine: the lock decides. A timeout is an error (exit 1) that names the log file.
- **`engine stop`** writes `engine.stop` and waits for `engine.json` to go away. The Engine removes the file, takes no
  new jobs, waits up to 30 s for its children and exits **without killing them**: their leases expire, and the next
  Engine adopts or requeues them. With nothing running, `engine stop` writes nothing and says so.
- **`engine status [--json]`** prints `running`, `pid`, `version`, `started_at`, `uptime_seconds`, `api_port`,
  `state_path`, `lock_path`, `log_dir`, `counts` (one entry per state), `running_jobs` and `autostart`. It exits **0**
  whether or not the Engine runs: `running` says which, and a status query is not an error. Without `--json` the
  autostart entry's `last_result` is printed in words with the number in brackets: the Task Scheduler answers an
  HRESULT, and `last result: running (267009)` says what `last result: 267009` does not
  (`osplatform.task_result_text`; 0 ok, 267009 running, 267011 has not run yet, 267014 terminated by the user,
  2147750687 already running). `autostart.home` is the data directory the entry starts, and
  `autostart.other_installation` is true when that is another installation's (ADR 0026 §1).
- **`engine install [--json]`** registers the Engine at login. It is human-only: it needs an interactive terminal,
  prints what it will do (the platform, the entry and its path or name, the exact command, the data directory, the
  environment file on Windows, the GUI launcher's path, and that the old weekly task is removed once the new entry is
  registered), and asks for the typed confirmation `install engine`. It then asks one more yes/no question, default
  no: create a launcher that runs `agimaestro gui` (ADR 0018 §1). On Windows that is a `.lnk` in the user's Start Menu
  Programs folder, created through PowerShell's `WScript.Shell` COM object; on Linux a `.desktop` entry in
  `~/.local/share/applications`; on macOS nothing is created and the command is printed instead. It refuses (exit
  **4**) when the data directory is redirected, like `schedule install` did. It installs the entry first and checks
  its `status`; only when the entry is registered does it remove the old `\AGIMaestro\Weekly` task, so a failed
  install leaves the working task in place and says so.
  Then it starts the Engine: on Windows with `ensure_engine` (the task starts at the next logon), and on Linux and
  macOS by waiting for the supervised Engine's `engine.json`, after stopping a running Engine the service manager does
  not own, so no second Engine races the unit. On Linux without a user systemd instance it reports `unsupported`
  with the reason and installs nothing: there is no cron fallback. The install itself is one shared function,
  `cli.install_engine_autostart`, which the GUI's `engine.install` family runs too (ADR 0019 §2.1); the gate, the
  printed plan and the shortcut's question stay in the command. The GUI passes `wait_stop=False`: its request is served by
  the very Engine a waiting stop would end, so the entry is installed whole first and the restart goes to the
  detached helper `engine.restart` uses, which starts the entry the install just registered
  (`systemctl --user start`, `launchctl kickstart`) instead of an unsupervised Engine; the answer reaches the browser
  before the Engine stops.
- **`engine uninstall [--json]`** is human-only too (the typed confirmation `uninstall engine`): it removes the entry,
  removes the GUI launcher `engine install` created, removes any older Startup-folder tray shortcut, asks a running
  tray icon to close, and stops the Engine. A stop that times out exits **1**, as
  `engine stop` does. On Windows a task that was never registered is reported as `NOT_PRESENT`, and any other failure
  of the removal is reported as `ERROR` with its message instead of being read as a missing task. The removal is one
  shared function, `cli.uninstall_engine_autostart`, which the GUI's `engine.uninstall` family runs too; the GUI
  passes `wait_stop=False`, so the entry and the launcher are removed whole first and the stop is written without
  waiting, exactly as `engine stop` does, and the answer reaches the browser before the Engine stops. A login entry
  that starts another installation's data directory is left as it is, with the shortcuts made with it, and reported as
  `OTHER_INSTALLATION`: only this installation's Engine stops.
- **`engine rotate-token [--json]`** replaces the local HTTP API's bearer token. It is human-only: it needs an
  interactive terminal, prints what it will do, and asks for the typed confirmation `rotate token`; it refuses under
  the advisor role. It writes a new `engine-token` in the data directory (readable by the user only) and prints the
  token once, for the user to put in their client's configuration. The running Engine reads the token file again on
  every request, so the old token stops working at once and no restart is needed. The token is never logged, and
  `redaction.py` scrubs the `agm_engine_` prefix wherever it could appear. The rotation is one shared function,
  `engine.api.rotate_token_document`, which the GUI's `engine.rotate_token` family runs too (ADR 0019 §2.1); the GUI
  drops the token from its answer, because no GUI answer carries a secret.
- **`upkeep [show] [--json] [--limit N]`** prints what the program did by itself: the switch (`[upkeep] enabled`),
  when it last looked, the journal's newest actions with their kind, code, status, reason and the command that undoes
  one, how many actions the last seven days hold and how many of them failed, the settings the program tuned itself
  with their default and reason, the advisor's last review, and the program's own version and update state
  (ADR 0025 §6). `--limit` bounds the actions (fifty by default, two hundred at most). `--json` prints the document
  the Upkeep screen and `GET /api/v1/upkeep` answer, field for field.
- **`upkeep undo <action_id>`** undoes one action through `upkeep.undo`, exactly what the screen's button runs: the
  old repository path is put back, or a tuned setting returns to its earlier value, and the journal row becomes
  `UNDONE`, which keeps that repair from returning for the same subject. An unknown id is a usage error (exit **2**),
  and an action that only repeated a decision is refused (exit **4**) with the journal's own reason.
- **`upkeep run [--json]`** queues one `upkeep` job now (the dedupe key `upkeep`, so a pass already queued answers with
  its own id) and starts the Engine when nothing runs. It is not human-only: the pass only repairs what a rule allows.
- **`upkeep on|off [--json]`** writes `[upkeep] enabled` through `config_edit`, so the file keeps every other line and
  comment; `off` stops sections 1 to 4 of ADR 0025 and keeps the alerts.
- **`update [--check] [--json]`** is the program's own update (ADR 0025 §5). Without `--check` it shows the installed
  and the available version, the mode, what stands in the way, and asks for the typed confirmation
  `update to <version>`; it then starts the helper, follows its log and prints the result. It is human-only (a
  terminal, the typed confirmation, and a refusal under the advisor role) and refuses (exit **4**) when no newer
  version is offered or a blocker stands — a running job, another update, a checkout with uncommitted changes or on
  another branch. The Engine and the GUI stop for about a minute; the database is backed up and verified first, and
  the previous version is installed again when the new Engine does not answer. `--check` only asks the origin the
  program was installed from, prints the answer (what is installed, the origin, the status and the reason, and what is
  available) and changes nothing; it needs no terminal.
- **`update mode notify|auto|off`** writes `[update] mode` through `config_edit`. `notify` is the default (an alert
  with a button), `off` asks nothing, and `auto` needs the interactive terminal and the typed confirmation
  `update mode auto`, because new code then arrives without being asked for.
- **`gui [--no-browser] [--no-start] [--json]`** opens the GUI (ADR 0018 §1). It reads `api_port` from
  `engine.json`, prints `http://127.0.0.1:<port>/ui/` and opens the default browser unless `--no-browser`. When no
  GUI password is set it also creates the one-time setup token (`gui-setup-token` in the data directory, readable by
  the user only) and prints and opens `http://127.0.0.1:<port>/ui/#setup=<token>`: the fragment is never sent to the
  server, so the
  token stays out of every request log, and the first visit needs it to set the password. Under
  `AGI_MAESTRO_ROLE=advisor` the URL carries no fragment, because the advisor must not be able to set the owner's
  password. When the Engine is not running it **starts it** (`runner.ensure_engine`, exactly `engine start`, and the
  wait for `engine.json` is the wait for the API's port), so one command is enough on a machine where nothing runs
  yet; a start that fails prints the reason and the Engine's log path and exits **4**. `--no-start` refuses instead
  (exit **4**), and so does an Engine whose `[engine] api = false` turned the listener off. It is not human-only: it
  decides nothing.
- **`gui --logout-all [--json]`** bumps `gui-epoch`, so every GUI session ends at its next request. Not human-only.
- **`gui --reset-password [--json]`** is human-only (a terminal and the typed confirmation `gui reset-password`,
  refused under the advisor role): it deletes `gui-password.json`, clears `gui-lock.json`, deletes
  `gui-setup-token`, bumps the epoch and raises `GUI_PASSWORD_RESET`. The next `gui` issues a fresh setup token, and
  the next visit sets a new password. The password, its rules, the lock and the sessions are in [gui.md](gui.md).
- **`jobs list [--state S] [--kind K] [--project P] [--limit N]`** prints the jobs, newest first (50 by default). An
  unknown `--state` is a usage error (exit **2**).
- **`jobs show <job_id>`** prints one job on the terminal: the id, its state and kind, the step's name (or `-`), the
  attempts, the project and the not-before time when they are set, the reason it is parked, the command to run for a
  `NEEDS_ATTENTION` job, the usage of each quota pool against its budget (see [Budgets](#budgets)) — with the
  verification share for an `audit` job — and the last 200 lines at most of its own log
  (`logs/engine/job-<job_id>.log`, scrubbed, so a token that reached a line is `<REDACTED>`). The terminal prints the
  step's name only. `--json` prints the whole document `GET /api/v1/jobs/<job_id>` returns, which carries more than
  the terminal shows: the payload, the result, the lease and process fields, and `steps` — the step the job reached
  with its name, the job's state and its start and end. It exits **3** for a job in `NEEDS_ATTENTION` (a human must
  act) and **1** for a job that `FAILED`, after printing the document.
- **`jobs cancel <job_id>`** cancels a `QUEUED`, `WAITING` or `NEEDS_ATTENTION` job at once, and the kind's
  `on_cancelled` hook closes what the job owned (an `audit` job's run, its verification run and its queue items). A
  `RUNNING` job only gets `cancel_requested`: the Engine kills its process tree, marks it `CANCELLED` and calls the
  same hook. The hook is idempotent, and every path that ends a job `CANCELLED` calls it (the runner's cancel and
  reap, the recovery pass, the child's own terminal write). An unknown job is exit **1**.
- **`jobs resume <job_id>`** requeues a `NEEDS_ATTENTION` job once the user cleared the reason it waited: a raised
  budget limit, an answered question, a fixed configuration. It is a general command, so it works for every kind, and
  it is human-only (a terminal and the typed confirmation `resume <job_id>`; refused under the advisor role). A job in
  any other state is refused with exit **1**. An `execution` job past its 24-hour window is refused too, and the
  message names `agimaestro approve --exec <exec_id>`: requeueing it would only park it again. An `execution` job
  that recorded no `exec_id` is requeued: there is nothing to resume, and the handler's fresh start is idempotent.

### The local HTTP API

The Engine also listens on `127.0.0.1` for the local HTTP API ([ADR 0015](adr/0015-engine.md) §5). It binds a port
chosen at start and publishes the real one as `api_port` in `engine.json` and in `engine status`. Setting
`[engine] api = false` in `config.toml` turns it off, and `api_port` is then null. It answers only with the bearer
token in `engine-token`, which the Engine creates at its start when it is missing and reads again on every request,
so `engine rotate-token` applies at once. The endpoints, the hardening and the actions it never exposes are in
[docs/api.md](api.md).

The `audit` kind runs the audit pipeline of one project, exactly as `audit-now` does, and records its step as it goes
(`primary:<pass>`, then `verification`, `finalize` and `replan`). The run's audit snapshot is taken when the run
starts, so the primary result is published against the state the audit actually saw. Each primary pass is saved as soon
as it finishes (`audit_primary_passes`, with the model that answered it, its attestation level and its conversation),
so a second attempt reuses the passes that completed and dispatches only the rest, then publishes everything
together. A run an active job owns is never marked `FAILED` or `STALE` by the stale passes: the
job's lease decides. A run whose job the user cancelled is closed `FAILED` (`AUDIT_JOB_CANCELLED`) at the cancellation
itself, with its verification work released: the runner calls the kind's `on_cancelled` hook once it killed the child's
process tree (and again from its reap, the recovery pass and the child's own terminal write, all idempotent), and
`jobs cancel` calls it for a job that had no child. The hook leaves a run another worker still holds alone (an
unexpired lease whose `verifier-worker-<pid>-...` owner is not the cancelled child's pid, or a verification attached to
a conversation), and it fails every non-terminal queue state. A finalized report (`READY_FOR_REVIEW`,
`PENDING_APPROVAL`) is never touched, and a cancelled run that replaced a report gives that report back, exactly as a
failed replacing audit does. A run left in `PREFLIGHT` by a crash is closed `FAILED` (`INTERRUPTED_IN_PREFLIGHT`)
before the next attempt starts a fresh one, and a run that cannot be resumed because `HEAD` or the working tree changed
is closed `FAILED` (`REPO_CHANGED_BEFORE_RESUME`) so the fresh run audits the current code. `audit-now --background`
enqueues that job and prints its id (`--json` prints the job), and MCP `agimaestro_audit_now` always enqueues it. Only
the MCP call records `AUDIT_NOW_LAUNCHED_FROM_CHAT` and counts toward the chat's daily limit; the terminal and
scheduled enqueues record `AUDIT_JOB_ENQUEUED` and are unlimited.

The `execution` kind runs an approved execution, exactly as `execute-approved` does, and resumes it after an
interruption ([ADR 0015](adr/0015-engine.md) §3). Its payload carries `project_key`, `run_id`, `approval_id`, `exec_id`
and `trigger`; `exec_id` is empty until the execution exists, and the first attempt records it in the payload, in the
step and in `execution_runs.engine_job_id`. A later attempt of the same job resumes that execution: the finding that
was in progress is rolled back to its checkpoint and done again, the findings already committed stay committed, and the
loop continues with the rest. The approval was consumed when the execution started and is never consumed twice; the
resume is authorized by the execution's own record for 24 hours from the interruption, measured from the job's last
heartbeat, and after that the job becomes `NEEDS_ATTENTION` with `agimaestro approve --exec <exec_id>`. That command
requeues the job whose payload carries this `exec_id`; when no active job holds it any more (it failed, was cancelled,
or the Engine lost it), it enqueues a new `execution` job whose payload carries the `exec_id` and the new approval, so
the handler resumes the execution instead of starting another one. When another execution's job holds the project's
`dedupe_key`, it refuses (exit **1**) and names that job, because the Engine would run that one. The approval it
records is bound to that execution and can never start a fresh one, and every `AUTHORIZED` approval bound to the
execution is consumed when the resume ends. A worktree that is gone or damaged is `NEEDS_ATTENTION` too, and is never
recreated. A fresh start whose own approval cannot be used (expired, revoked, consumed or unknown) fails the job
without a retry, and the reason names what to do: renew the approval with `agimaestro approve --project <key>` and
start again with `agimaestro execute-approved --project <key> --background`. A failed job notifies the user
(`JOB_FAILED`) and frees the project's `dedupe_key`, so a new start is never blocked by it. An approval bound to an
execution (`approve --exec`) is refused as a fresh start, whichever way it is named: `execute-approved` and
`agimaestro_start_execution` both answer with `agimaestro approve --exec <exec_id>`.
`execute-approved --background` enqueues the job (`dedupe_key` `execution:<project_key>`) and prints its id; MCP
`agimaestro_start_execution` always enqueues it, and its answer carries `job_id`. A finding interrupted after
its repro phase is rolled back to its checkpoint from before the repro and the phase runs again; only a finding whose
fix was already committed keeps its pinned repro, as its E3 evidence.

The `delivery` kind pushes the review branch, opens the pull request and polls GitHub CI, one step per wake
(`push`, then `ci`). While CI runs the job is `WAITING` with a 30 s `not_before`, so a delivery waiting for CI is never
a running process; the delivery records `ci_started_at`, whether a green result was seen and its `gh` errors on
`execution_runs.delivery_json`, so the 30-minute timeout and the error count survive a park. `agimaestro deliver
--exec <id>` runs the same steps in a loop for a terminal user.

The `verification` kind runs `VerificationWorker` passes over `verification_dispatch_queue` (which stays the
authoritative lease store) until nothing is due, then reports the counts, or parks at the earliest `next_attempt_at`
while a job waits for quota. `verifier-worker --background` enqueues it; the foreground command still runs one loop.

The `model_measure` kind runs the plan `models setup` runs (catalogue sync, the published index, one advisor review,
the routing proposal). The `model_review` kind runs one advisor review and the proposal; the six-hourly version check
enqueues it when `model_review.due` names a reason, with `dedupe_key = model_review:<date>`.

The `notify` kind delivers the notification outbox to the desktop and the webhook (§6, below). One job delivers every
row that still has a pending channel, so a burst of events costs one job; a channel that fails is retried with the
backoff of 1 min, 5 min and 30 min and becomes `failed` after the fourth attempt, and the job parks at the earliest
retry time. A missing desktop facility is `skipped`, never an error.

The states are `QUEUED`, `RUNNING`, `WAITING` (parked until `not_before`: a quota park, a retry backoff, a delivery
waiting for CI), `SUCCEEDED`, `FAILED`, `CANCELLED` and `NEEDS_ATTENTION` (waiting for the user, with the reason and
the command). A retry waits 30 s, then 60 s, then 120 s, up to 15 minutes, and a job that fails `max_attempts` times
(3 by default) becomes `FAILED`. A park is not a crash: claiming a due `WAITING` job counts a wake (`wake_count`), not
an attempt, so a quota park never spends the retry budget; after `[engine] max_quota_parks` parks (8 by default, 1-100)
the audit job becomes `NEEDS_ATTENTION` instead of parking forever. `jobs resume` puts that count back to zero, so a job
the user resumed parks again instead of bouncing straight back. `[engine] max_jobs` in `config.toml` sets how many
jobs run at once (2 by default, 1-8), and a kind may set its own `max_concurrent`.

The Engine logs one line per state change to `logs/engine/engine-<date>.log`, and each job child writes its own
stdout and stderr to `logs/engine/job-<job_id>.log`. No secret is written to either.

### Autostart

`engine install` writes one entry per platform, and `engine status` reports it under `autostart` (`installed`,
`enabled`, `platform`, `entry`, and the last result where the platform has one).

| Platform | Entry | What it does |
|---|---|---|
| Windows | the scheduled task `\AGIMaestro\Engine` | `AtLogOn` for the current user, no administrator rights (`RunLevel Limited`), one instance, no time limit, three restarts a minute apart, a start after a missed time, allowed on batteries. The action runs `pythonw.exe -m agi_maestro --env-file "<data dir>\engine-env.json" engine run` from the package's import root: no `cmd.exe`, so no console window. `engine-env.json` carries the kept environment and is restricted to the user |
| Linux | `~/.config/systemd/user/agimaestro-engine.service` | `ExecStart` is the argv, `WorkingDirectory` the package's import root, the environment is in `Environment=` lines, `Restart=on-failure`, `RestartSec=5`, `RestartPreventExitStatus=4`, `StartLimitIntervalSec=300`, `StartLimitBurst=5`, `WantedBy=default.target`; then `systemctl --user daemon-reload` and `systemctl --user enable --now agimaestro-engine.service`, or `enable` and `restart` when the unit is already active |
| macOS | `~/Library/LaunchAgents/com.agimaestro.engine.plist` | `ProgramArguments` is the argv, `WorkingDirectory` the package's import root, `EnvironmentVariables` the environment, `RunAtLoad` true, `KeepAlive` `{"SuccessfulExit": False}`, `ThrottleInterval` 30, stdout and stderr in `logs/engine/`; then `launchctl bootstrap gui/<uid> <plist>`, with `bootout` first when the agent is already loaded |

The entry keeps only `AGI_MAESTRO_HOME`, `AGI_MAESTRO_CONFIG`, `AGI_MAESTRO_DB` and `PYTHONPATH`, and only when they
are set: a login session does not inherit the shell that ran the install. On Windows they travel in
`engine-env.json`, which `python -m agi_maestro` applies before the CLI computes its paths; the file must be a JSON
object of strings and only those four names (and `AGI_MAESTRO_ENGINE_SUPERVISED`) are accepted, so a hand-edited file
cannot set anything else. `WorkingDirectory` is what lets `-m agi_maestro` resolve from a source checkout when
`PYTHONPATH` is not set. Every platform command runs as an argument list, never through a shell. On Linux the output
also names `loginctl enable-linger <user>` as an optional step that keeps the Engine running after logout; the
program never runs it.

The systemd unit and the launchd agent set `AGI_MAESTRO_ENGINE_SUPERVISED=1`. With it set, an upgrade drain does not
spawn a new Engine: it exits **75**, and `Restart=on-failure` / `KeepAlive` restart the unit with the new code. Without
it (the Windows task, `engine start`, a foreground `engine run`) the drain keeps spawning the new version itself. A
clean `engine stop` exits **0**, which neither supervisor restarts, and exit **4** (another Engine holds the lock)
never restarts either: systemd is told with `RestartPreventExitStatus=4`, and a supervised Engine exits 0 on it
because launchd has no per-exit-code setting. `StartLimitIntervalSec`/`StartLimitBurst` and `ThrottleInterval` bound a
crash on start. On Linux and macOS `engine install` stops a running Engine the service manager does not own, then
waits for the supervised Engine's `engine.json` instead of spawning a second one; a re-install restarts an active unit.

## Notifications

Every event the user should hear about is one row of `notification_outbox` ([ADR 0015](adr/0015-engine.md) §6,
migration 28): its `event`, its `severity` (`info`, `warning` or `error`), a short English `title` the program builds,
the `ids` of the run, job or execution it concerns, a `link` (the report path or the pull request URL), and the state
of each channel (`pending`, `sent`, `failed` or `skipped`). A row never carries code, finding evidence or a secret.

| Event | When it fires | Severity |
|---|---|---|
| `REPORT_READY` | `finalize_verified_report` leaves the run `READY_FOR_REVIEW` | info |
| `PR_OPENED` | a delivery opened a pull request (or ended `PR_OPEN` for the user) | info |
| `PR_MERGED` | a delivery merged its pull request | info |
| `DELIVERY_FAILED` | a delivery ended `FAILED`, or could not be queued at all | error |
| `DELIVERY_FAILED` (the pull request's own end) | the owner closed the pull request without merging it
  (`PR_CLOSED`): the fix is not in their branch, nothing is retried, and the title says "closed without
  merging" rather than that the pull request is open | warning |
| `JOB_FAILED` | an Engine job ran out of attempts (a retry is not an event) | error |
| `JOB_NEEDS_ATTENTION` | an Engine job became `NEEDS_ATTENTION` | warning |
| `QUOTA_PARKED` | an audit or a verification job parked for the provider's quota | info |
| `TOOL_IMAGE_MISSING` | a pinned tool image is missing during an audit | warning |
| `BUDGET_EXHAUSTED` | the per-job budget refused a dispatch (see [Budgets](#budgets)) | error |
| `TABLE_CHANGED`, `PROPOSAL_WAITING`, `NEW_MODELS`, `MODELS_REMOVED`, `MEASURED`, `MODEL_WITHDRAWN` | the model notices of `model_notices.py` | info, except `PROPOSAL_WAITING`, `MODELS_REMOVED` and `MODEL_WITHDRAWN` (warning) |

The same event and ids within ten minutes give one row. After each row the Engine's `notify` job is enqueued
(`dedupe_key = "notify"`); when the Engine is not running the rows wait, and MCP `agimaestro_get_status` and the API's
`/notifications` still show them.

`[notifications]` in `config.toml`:

```toml
[notifications]
desktop = true          # the desktop channel (default true)
webhook = false         # the webhook channel (default false)
events = ["REPORT_READY", "PR_OPENED", "PR_MERGED", "DELIVERY_FAILED", "JOB_FAILED",
          "JOB_NEEDS_ATTENTION", "QUOTA_PARKED", "TOOL_IMAGE_MISSING", "BUDGET_EXHAUSTED",
          "TABLE_CHANGED", "PROPOSAL_WAITING", "NEW_MODELS", "MODELS_REMOVED", "MODEL_WITHDRAWN"]
min_severity = "info"   # info, warning or error (default info)
```

`events` defaults to every event except the model notices' `MEASURED`; an empty list delivers nothing. A row whose
event or severity the settings filter out is still written — the outbox is the record of what happened — with both
channels `skipped` and the reason.

- **The desktop channel** is `osplatform.desktop_notify`: a toast through the Windows Runtime from PowerShell on
  Windows (app id `AGI Maestro`, no new dependency), `notify-send` on Linux when it is on `PATH`, and `osascript` on
  macOS with the text passed as `argv` through `on run argv`. Every command runs as an argument list, never through a
  shell. A missing facility is `skipped` with the reason, never an error.
- **The webhook channel** POSTs a JSON body in one of three formats: `generic`
  (`{"event", "severity", "project", "title", "ids", "link", "at"}`), `ntfy` (a plain-text body with the `Title` and
  `Priority` headers) or `discord` (`{"content": ...}`). Each format carries only those fields. The timeout is 10 s and
  the body is capped at 2 KB.
- **The owner's language.** The row keeps the program's English title, which is what `notify list --json`, the API and
  the MCP tool answer. The two channels that speak to the owner — the toast and the webhook — write its title and the
  body's `Project:` line in the language the owner reads: the one the GUI uses for this owner when the program stores
  one, else the operating system's UI language, else English ([ADR 0008](adr/0008-internationalization.md),
  [ADR 0022](adr/0022-tray-icon.md) §5). The texts are `agi_maestro/notification_text.py`, keyed by event with the row's
  params, and an event the catalogue does not know yet answers the stored English sentence.
- **The address is a secret.** It lives in `secrets.toml` next to `config.toml`, readable by the user only, and never
  in `config.toml`. It is set only by `notify webhook set` (human-only: an interactive terminal, the typed
  confirmation `set webhook`, refused under the advisor role), which reads it from a prompt that does not echo it
  (`getpass`) and never from `argv`. `notify webhook show` prints it masked (the scheme, the host and the last four
  characters), and `notify webhook remove` is human-only too. MCP and the API can neither read nor change it.
- **The address is checked:** `https://` only, no user name or password, and every address its host resolves to must
  be public — a loopback, link-local or private address is refused at send time. A redirect is never followed.
  `redaction.py` scrubs the Discord and Slack webhook paths and query tokens, and the raw address never reaches a log,
  an error, an event or a job's `last_error`.

Commands:

- **`notify test [--channel desktop|webhook] [--json]`** sends one test notification through the same path a real
  event takes (no outbox row: a test is not an event). Without `--channel` it uses every channel `[notifications]`
  enables. It exits **1** when no channel could send it.
- **`notify list [--limit N] [--json]`** prints the recent outbox rows, newest first (20 by default), with their
  severity, event, title and the state of each channel.
- **`notify webhook set [--format generic|ntfy|discord] [--json]`** stores the address (human-only). The work after
  the confirmation is `notifications.write_webhook`, which the GUI's `notify.webhook_set` family runs too (ADR 0019
  §2.1), with the same `--format` choice and no secret: the address and its format are the whole file.
- **`notify webhook show [--json]`** prints the masked address and its format, or says none is set.
- **`notify webhook remove [--json]`** deletes `secrets.toml` (human-only), through
  `notifications.remove_webhook_document`, which the GUI's `notify.webhook_remove` family runs too.

## Budgets

A simple per-job budget for each quota pool ([ADR 0015](adr/0015-engine.md) §8, migration 29). It bounds what one
unit of work may spend, so a runaway audit or a measurement loop cannot drain an account.

- **The scope.** An Engine job's scope is its `job_id`: the `_job` child exports `AGI_MAESTRO_BUDGET_SCOPE`, and every
  dispatch it makes is counted under it. A foreground CLI command that dispatches models gets its own scope id,
  `CLI-<stamp>-<hex>`, set once per process. The audit's verification counts under `<scope>:verification`, so
  `[budget.audit]` and `[budget.verification]` are independent (ADR 0014 §5 keeps verification's share). A primary
  pass the audit budget refuses stops the audit before verification: the job waits (`NEEDS_ATTENTION`, naming the
  setting to raise), and `agimaestro jobs resume <job_id>` re-runs only the passes that did not finish, so a report
  is never published from the passes the budget refused. A pass that fails on its own (a broken answer, a backend
  error, a provider quota) while another pass finished does not park the run: the finished work is published, and the
  audit says it is partial — the report's Scope section names the pass, its checks and its reason under
  `Audit Coverage: PARTIAL`, and the Engine job's result carries `partial_passes`. While an `audit` job of the
  project waits that way (an `engine_jobs` row with `dedupe_key = 'audit:<project_key>'` and
  `state = 'NEEDS_ATTENTION'`, whatever the run's status: `VERIFICATION_BLOCKED`, a report a follow-up audit
  is replacing, ...), `agimaestro_audit_now` and
  `audit-now --background` answer `AUDIT_WAITING_FOR_USER`, and the foreground `dispatch` refuses with that reason,
  each with the `job_id` and the commands `agimaestro jobs resume <job_id>` / `agimaestro jobs cancel <job_id>`,
  never "already running"; the `agimaestro_get_status` project row carries `engine_job_id` and `engine_job_state`,
  with the job's reason while it is `NEEDS_ATTENTION`. A verification the `[budget.verification]` share refuses
  parks the run `VERIFICATION_BLOCKED` with a `BLOCKED_CONFIGURATION` queue item (`BUDGET_EXHAUSTED`); the next
  audit resumes that run, scoped to it, instead of starting a new one.
- **The pool.** Every recorded dispatch stores the candidate's quota pool, as the router and the quota readers name
  it (`Gemini Models`, `Claude and GPT models`, `Mistral API`, `codex`, `local`); when none is known, the backend name.
- **The kinds.** `audit`, `verification`, `repair`, `model_measure`, `model_sync`, `advisor_report` and `cli`. Each is
  a `[budget.<kind>]` table of pools, and `"*"` applies to every pool without its own entry.
- **What is counted.** The `model_dispatches` rows of the scope and pool: one request each, their tokens and their
  cost. A skipped attempt and a refused one are not requests, because nothing was sent. An advisor turn counts under
  `[budget.advisor_report]` through `advisor_turns`: one request per turn, its tokens and its cost, checked before the
  turn.
- **The defaults** are generous, and a missing value means no limit:

  | Kind | Pool | Limits |
  |---|---|---|
  | `audit` | `"*"` | 200 requests, $10 |
  | `model_measure` | `"*"` | 400 requests |
  | `verification`, `repair`, `model_sync`, `advisor_report`, `cli` | — | no limit |

- **The settings.** Each value is optional and positive:

  ```toml
  [budget.audit."Gemini Models"]
  max_requests = 60
  max_tokens = 4000000
  max_cost_usd = 5.0
  ```

  An unknown kind, an unknown limit key and a value that is not positive are refused with a clear error by
  `budget show`; a dispatch never fails because of a typo, and a pool whose every value was dropped keeps the kind's
  default, so a typo never widens a limit.
- **Enforcement.** The check runs before every dispatch, in the one place every dispatch goes through. The scope's
  recorded usage for the candidate's pool, plus this dispatch counted as one request, must not cross a limit. When it
  would, the dispatch is not made: the result is `BUDGET_EXHAUSTED`, which never falls back to another candidate of
  the same pool (a candidate of another pool may still be tried, exactly as a quota-exhausted pool is skipped), a
  `BUDGET_EXHAUSTED` event records the scope, the pool, the limit and the usage, and a notification is sent.
- **What the user sees.** A job turns the refusal into `NEEDS_ATTENTION` with the reason and the command that names
  the setting to raise (`raise [budget.audit."Gemini Models"] max_requests in <config.toml>`), so `jobs show` exits
  **3**. A foreground command exits **4** (refused by policy).
- **`budget show [--json]`** prints the effective limits per kind and pool, after validating `[budget]`. The document
  is `{"budget": {kind: {pool: {"max_requests", "max_tokens", "max_cost_usd"}}}, "kinds": [...], "limit_keys": [...],
  "config_path": ...}`.
- **`jobs show <job_id>`** prints the job's usage per pool against its limits, and `GET /api/v1/jobs/<job_id>` returns
  the same `budget` document (`{"scope", "kind", "pools": [{"pool", "requests", "tokens", "cost_usd", "limits"}]}`).

## Usage and quota

The usage and quota dashboard ([ADR 0016](adr/0016-additions.md) §2, migration 31). One document, built by
`usage.build_usage`, is what `agimaestro usage`, `GET /api/v1/usage` and the MCP read tool `agimaestro_usage` answer:
the CLI, the API and MCP cannot disagree.

- **The totals** are `model_dispatches` plus `advisor_turns`. A dispatch counts only when it really ran: a `SKIPPED`
  attempt, a `BUDGET_EXHAUSTED` refusal and an in-flight `PENDING` reservation sent nothing, so they are left out. An
  advisor turn is one request, with the tokens and the cost the CLI reported; it has no project, so under `project`
  it is its own group, `advisor`.
- **The project.** Every dispatch records the project it was made for (`model_dispatches.project_key`): the
  dispatcher's recorder, the budget's reservation and its measurement path fill it. A dispatch that names no project
  (a measurement, a foreground command) counts as `unattributed`. A row written before migration 31 was backfilled
  from its budget scope where that scope named an Engine job, and stays `unattributed` otherwise.
- **The periods** are `today` (the calendar day in UTC, the clock every stored timestamp uses), `7d`, `30d` and
  `month` (the calendar month to date). A period longer than `[retention] record_days` is cut to it — the older rows
  are pruned, so counting them would report a total the database no longer holds — and `period.cut_to_days` says so.
- **The groupings** are `project`, `kind` (the `[budget.<kind>]` table), `pool` (the quota pool) and `model` (the
  model ref the router chose).
- **The quota windows.** Every quota read records one `quota_samples` row per `(pool, window)`, so a pool with two
  windows (Codex's primary and secondary) is two windows, never one mixed row. Each window in the document carries
  its latest sample, its reset time, and a **forecast**: the time it runs out at the rate measured from its samples
  since the last reset. `seconds_left` is measured from now and is never negative: a run-out time that has passed is
  `seconds_left: 0` with `exhausted: true`, and `runs_out_at` keeps the time it was estimated at. With fewer than two
  samples since the reset, with no reset time, or with no consumption, the forecast is `unknown` with the reason and
  its stable `reason_code` (`no_reader`, `no_sample`, `no_reset`, `too_few_samples`, `no_consumption`,
  `no_percentage`, `unreadable_time`, `already_reset`), and so is a pool no reader reports (a reader that has no
  reader for its pool says so in its reading, and the dashboard reports the pool as having no reader rather than as a
  reader that reported no percentage). It never guesses.
- **How fresh a reading is.** Reading the quota is free — `agy -p /usage` spends nothing and the Codex reader reads a
  local session log — so the Engine re-reads the quota of every installed backend at its start and then at most every
  **30 minutes** (`quota_refresh.QUOTA_REFRESH_SECONDS`), in a background thread with a guard: the loop never waits
  for a reader, two reads never overlap, and a reader that raises or times out is logged (`QUOTA_REFRESH_FAILED`) and
  leaves the last sample as it is. The pass writes `QUOTA_REFRESHED` with the samples per pool, or
  `QUOTA_REFRESH_SKIPPED` when the latest discovery snapshot names no installed backend. The extra rows are pruned by
  `[retention] record_days` like every other record (`maintenance._prune_quota_samples`). Every window carries
  `read_at` and `stale`: a reading older than **two refresh intervals** (an hour), or one no Engine refresh produced
  at all (a snapshot reading with no sample), is `stale: true`, and the Usage screen marks it instead of presenting it
  as current. A window whose `reset_at` has passed is over: `percent_left` is `null` with the reason
  `"the window has already reset"` (`reason_code: already_reset`), the old value is kept apart in
  `percent_left_before_reset`, and the pool's reserve is `off` because the old percentage no longer means anything.
- **`usage [--period today|7d|30d|month] [--by project|kind|pool|model] [--refresh] [--json]`** prints the document,
  or a text table without `--json`: the period, the totals, one line per group and one line per quota window. A
  window's line always shows its latest percentage and its reset time when it has them, then the forecast or
  `unknown (reason)`. `--refresh` re-reads every installed backend's quota first (the same path discovery and the
  reserve use) and records the samples, so the document shows what the readers answer now; the MCP tool
  `agimaestro_usage` has no such flag, because it is declared read-only and never starts a backend CLI. A period or a
  grouping the dashboard does not offer is exit **2**, and so is a `[retention]` table that cannot be read.

```json
{
  "generated_at": "2026-12-09T02:01:09+00:00",
  "period": {"name": "7d", "start": "...", "end": "...", "days": 7.0, "requested_days": 7.0, "cut_to_days": null},
  "group_by": "project",
  "totals": {"requests": 12, "input_tokens": 1200, "output_tokens": 800, "total_tokens": 2000, "cost_usd": 0.42},
  "groups": [{"key": "svc", "requests": 10, "input_tokens": 1000, "output_tokens": 700, "total_tokens": 1700,
              "cost_usd": 0.4}],
  "quota": {
    "windows": [
      {"pool": "codex", "window": "5h", "percent_left": 57.5, "percent_left_before_reset": null,
       "reset_at": "2026-12-09T14:08:08+00:00", "read_at": "2026-12-09T02:00:00+00:00",
       "source": "codex session log (5h window)", "stale": false, "expired": false,
       "forecast": {"status": "known", "reason": null, "reason_code": null,
                    "runs_out_at": "2026-12-09T09:30:00+00:00", "seconds_left": 27000.0,
                    "percent_per_hour": 7.5, "samples": 3, "before_reset": true, "exhausted": false},
       "reserve": {"percent": 20, "for": ["verification", "repair"], "state": "enforced", "reason": null}},
      {"pool": "claude", "window": null, "percent_left": null, "percent_left_before_reset": null,
       "reset_at": null, "read_at": null, "source": "", "stale": false, "expired": false,
       "forecast": {"status": "unknown", "reason": "no reader for this pool", "reason_code": "no_reader",
                    "runs_out_at": null, "seconds_left": null, "percent_per_hour": null, "samples": 0,
                    "before_reset": null, "exhausted": null},
       "reserve": {"percent": null, "for": [], "state": "off", "reason": "no reserve for this pool"}}
    ],
    "pools_without_reader": ["claude"]
  },
  "retention": {"record_days": 180}
}
```

### Reservation for scarce models

A pool can keep a share of its remaining window for the budget kinds that need it most
([ADR 0016](adr/0016-additions.md) §2). It is a `[quota.reserve]` table of `config.toml`, one entry per pool:

```toml
[quota.reserve]
"Gemini Models" = { percent = 20, for = ["verification", "repair"] }
```

- **The keys.** `percent` is an integer from **1 to 90**, and `for` is a list of budget kinds — the `[budget.<kind>]`
  kinds above: `audit`, `verification`, `repair`, `model_measure`, `model_sync`, `advisor_report` and `cli`. A
  percentage outside 1-90, a `for` that is not a list, an unknown kind and an unknown key refuse to load, with the
  reason: `budget show` reports them (exit **1**), and so does every reader of the table — the dispatch path, `usage`
  and the Engine kinds — so a typo stops the audit, the execution or the measurement with the reason instead of
  silently turning the reserve off.
- **The reading.** The reserve is enforced on the pool's **tightest known window**: the latest `quota_samples` row of
  the window with the least left, so a pool with two windows (Codex's primary and secondary) is never mixed. A sample
  older than **5 minutes**, or one whose `reset_at` has already passed, is read again first, through the backend that
  owns the pool (`Backend.read_quota`, the path discovery uses), and the new samples are recorded: a job that wakes at
  the window's reset time sees the new window, not the sample it parked on. A pool with no sample at all, or whose
  re-read produced nothing newer, has an **unknown** quota: the reserve is not enforced and nothing is skipped.
- **The skip.** When the remaining window is at or below `percent`, a candidate of that pool is skipped for every
  budget kind **not** in `for`, with the reason
  `QUOTA_RESERVED (<pool> <left>% <= <percent>% reserved for <kinds>)`. The dispatcher applies it where `QUOTA_LOW`
  lives, and `budget.reserve_measurement` applies it to a measurement. The caller's budget kind decides: there is no
  translation from task types, so `CRITICAL_VERIFICATION`, `REPAIR_PLANNING` and every later task type count under
  the kind their caller names.
- **No starvation.** `QUOTA_RESERVED` is a quota park like `QUOTA_LOW` for every kind that can meet it. When it was
  the only reason no candidate ran, the job waits instead of failing: `not_before` is the window's reset time when
  the reader knows it, else **15 minutes** from now, and every wake reads the quota again. A reserve park does **not**
  count toward `[engine] max_quota_parks`, so a job is never moved to `NEEDS_ATTENTION` before the window resets. The
  repair worker and the `execution` kind park the same way: a sole-candidate reserve skip there makes the job wait,
  it is not a failed dispatch, and the finding is not rolled back. A measurement the reserve skips is **postponed**,
  not failed: `measurement_plan` defers it with `QUOTA_RESERVED`, and a direct measurement call raises
  `ReservePostponed` instead of dispatching.
- **The dashboard.** Every quota window of `usage` carries the pool's reserve: `percent`, `for`, and a `state` —
  `active` when the window is at or below the reserve (so a kind not in `for` is skipped), `enforced` when the
  reserve is configured and the window is still above it, and `off` when the pool has no reserve or the quota is
  unknown, with the reason in `reason`. The text table shows it on the window's line.

## The schedules

The Engine owns the schedules ([ADR 0015](adr/0015-engine.md) §4). Each one is a row of `engine_schedules`
(migration 27): its `schedule_id`, the kind it enqueues, its project, a five-field cron expression in local time, the
payload its job carries, whether it is enabled, whether a missed occurrence is caught up, and its last and next run.

- **The sources.** The Engine syncs the schedules from them, and never overwrites the user:
  - every enabled project has an `audit:<project_key>` schedule, from `projects.schedule_cron` (`0 4 * * 1` by
    default, Monday 04:00);
  - one global `model_sync` schedule, `30 3 * * 1` by default, which runs the old weekly job's first two steps
    (`agents --refresh`, then `models sync --probe --research-new --evidence --measure --propose`) before the audits;
  - one global `maintenance` schedule, `15 3 * * *` by default, the daily retention pass (see Retention, below).

  A row the user changed through `schedule set|enable|disable` is marked user-owned, and the sync then leaves its cron
  alone. The `enabled` flag is never written by the sync, so a schedule the user disabled stays disabled. An
  `audit:<project_key>` row whose project is gone is deleted, and the sync reports it as `removed` (the Engine's log
  says `SCHEDULE_REMOVED`).
- **What is due.** For each enabled schedule whose `next_run_at` is due, one job is enqueued with `schedule_id` set,
  `trigger: "schedule"` in the payload and the schedule's dedupe key: `audit:<project_key>` for an audit — the key a
  terminal, chat or GUI request uses too, so a project's audit is one job however it was asked for — and
  `schedule:<schedule_id>` for every other kind. Then `next_run_at` moves to the next occurrence after now. The dedupe
  key is what keeps a schedule from stacking jobs: a schedule whose job is still held adds nothing, and the Engine's
  log says `SCHEDULE_DEDUPLICATED`. `schedule run-now` enqueues the same job with `trigger: "manual"`, because the
  user asked for it now.
- **Catch-up.** When the Engine starts, a schedule whose `next_run_at` passed while the computer was off runs once,
  when `catch_up` is on (the default). Several missed occurrences give a single job, because `next_run_at` moves
  straight to the next future time. A schedule with `catch_up = 0` only moves on.
- **A disabled project.** Its schedule is left alone, but a due occurrence is not enqueued (the audit would only fail
  with "not registered or disabled"): the pass advances the schedule and logs `SCHEDULE_SKIPPED`. `schedule run-now`
  refuses such a schedule, and `weekly` skips it.
- **The pass cadence** is `time.monotonic`, not the wall clock: a system clock that steps backwards cannot stall the
  recovery and schedule passes.
- **`schedule list [--json]`** prints every schedule (its id names the kind and the project) with its English
  description, cron, whether it is enabled, its next and last run and the state of the job it last enqueued.
  `catch_up` appears only in `schedule list --json`: it is on by default and no command changes it. The command syncs
  first, so a project registered a moment ago already has its row.
- **`schedule set (--project P | --global model_sync|maintenance) <schedule>`** validates the expression (a bad one, or
  one that can never fire, is exit **2** and nothing is written) and stores it. For a project it also updates
  `projects.schedule_cron`. The schedule is one of `--cron EXPR`, `--daily`, `--weekdays`,
  `--weekly <mon,thu>` (day names or `0`-`6`, `0` is Sunday) and `--monthly <1-31>`, and the four worded ones take
  `--at HH:MM` (default 04:00). Exactly one of the five, and `--at` belongs to the worded four:
  `schedule set --project app --weekly mon,thu --at 04:00` stores `0 4 * * 1,4`. A day of the month above 28 is
  allowed and runs only in the months that have it, which `describe` says. The answer is the schedule in words, its
  cron line, and when the next audit runs (the local time of the machine, never the raw UTC stamp).
- **`schedule enable|disable (--project P | --global model_sync|maintenance)`** flips the flag and marks the row user-owned.
  Enabling a schedule whose next run is already in the past moves it to the next occurrence.
- **`schedule run-now (--project P | --global model_sync|maintenance)`** enqueues the job now and calls `ensure_engine`. It does
  not move the schedule's own next run, and a job the dedupe key already holds leaves `last_run_at` and `last_job_id`
  alone; the output says `deduplicated: true` and the console says the job was already queued.
- **`weekly [--foreground]`** is "run every enabled schedule now": it syncs, enqueues each enabled schedule's job and
  calls `ensure_engine`. `--foreground` keeps the old in-process job (every step as its own process, then the
  advisor's report) for a debugging session. The work is `cli.run_all_schedules_now`, which the GUI's Routine family
  `schedule.run_all` runs too (ADR 0019 §2.2).
- **`schedule list`** prints the Engine's schedules in words first and the cron line second: `when` says when it runs
  (`Every Monday at 04:00`), `cron` is the expression next to it, `disabled` replaces a next run when the user disabled
  the schedule (the stored `next_run_at` belongs to the moment it was disabled and nothing will run it), and every time
  is the machine's own zone with its UTC offset, never the raw UTC microseconds the database keeps. `--json` prints the
  same documents it always did, each with `spec`: the machine form of the common cases, `{"kind": "daily", "time":
  "04:00"}`, `{"kind": "weekdays", "time"}`, `{"kind": "weekly", "days": [1], "time"}`, `{"kind": "monthly", "day": 1,
  "time"}`, else `{"kind": "custom"}` — what the GUI edits without a cron line. `cron.spec` and `cron.from_spec` are
  each other's inverse for those four, so a form never has to parse an expression.
- **`schedule status`** and **`schedule uninstall`** still manage the old weekly Windows task, which an earlier
  version registered. `schedule status` prints the task's `LastTaskResult` in words (`running (267009)`), because
  the Task Scheduler answers an HRESULT and the number alone says nothing. **`schedule install` refuses** (exit **4**): the Engine runs the schedules now, and
  `agimaestro engine install` registers the Engine at login and removes that task in the same step.

The cron parser is `src/agi_maestro/engine/cron.py`, with no dependency: the five fields, `*`, lists, ranges and
steps, the month and day names (`jan`-`dec`, `sun`-`sat`), and both `0` and `7` for Sunday. When the day of month and
the day of week are both restricted, a day matches when either one does. `*` and `start/step` in the day of week stop
at Saturday (`6`), so `1/2` is Monday, Wednesday and Friday; `7` is accepted only as an explicit value or range end.
`parse` is syntactic and `validate` adds the reachability check (`0 0 30 2 *` parses and never fires, so it is
refused). `next_after` works in local time and is correct across DST: a time that does not exist on a spring-forward
day is skipped, and an ambiguous time on a fall-back day runs once, at its first occurrence.

The `model_sync` kind runs both steps in process, in that order, under `locks/models-measure.lock` in the data
directory (the same lock every spending `models` command takes), and records a step for each. A `BUSY` lock parks the
job for 10 minutes (`waiting`), and `[engine] max_quota_parks` bounds the parks. The `advisor_report` kind is what a
finished scheduled audit enqueues when an advisor is set (`parent_job_id` names the audit job): it runs the existing
advisor report in `ask` mode and writes `reports/scheduled/<stamp>-advisor-report.md` in the data directory. Without
an advisor nothing is enqueued, and a skipped report never fails the job. The report is enqueued only after the audit
job's `complete` succeeded, so a fenced attempt or a cancelled job leaves none behind.

## Recovery and backups

`recover`, `backup`, `verify-backup` and `integrity-check` are the maintenance commands. Each is one function, so the
GUI's Routine families run the same pass (ADR 0019 §2.2). `restore` is the one that repairs the database itself, and
it is human-only:

- **`recover [--project P] [--stale-seconds N] [--force-stale] [--no-backup]`** is `cli.run_recovery`: the disk check,
  `PRAGMA integrity_check` and `PRAGMA foreign_key_check`, a verified backup (`--no-backup` skips it), the stale-run
  recovery, the interrupted deliveries and the moved-repository detection. `--force-stale` runs the stale-lock pass
  alone. The GUI's `maintenance.recover` family runs it with the command's own defaults.
- **`backup [--output-dir DIR]`** is `db.backup_and_verify`: a consistent online copy in `backups/database`, checked by
  a test restore. The GUI's `maintenance.backup` family runs it too.
- **`verify-backup --file PATH [--restore-to PATH]`** is `cli.verify_backup_document`: the backup is copied into a
  temporary file, its integrity and foreign keys are checked and its tables are counted. `cli.backup_file` resolves a
  *name* inside the data directory's `backups/` folder — the newest one when none is named — and the GUI's
  `maintenance.verify_backup` family takes that name, never a path, so a name can never reach another directory.
  `--restore-to` writes a target that is *not* the live database; naming the live database is refused (exit **4**)
  with a pointer to `restore`, which keeps the damaged file and removes its stale `-wal`/`-shm`.
- **`restore [--file BACKUP] [--json]`** is `cli.restore_command` and `db.restore_database`: the one command for a
  database that `initialize` refuses — corrupted, written by a newer version, or left half-migrated by a failed
  upgrade. It is human-only (an interactive terminal and the typed confirmation `restore database`, refused under
  `AGI_MAESTRO_ROLE=advisor`) and runs *before* `initialize`. A running Engine is refused (exit **4**) with the
  command that stops it, `agimaestro engine stop`. Without `--file` it takes the newest backup under `backups/` that
  verifies (integrity and a test restore); with `--file`, that backup. The verified copy is built beside the database
  and takes its place in one rename, the current file is kept as `backups/damaged-<timestamp>.db` together with its
  `-wal`/`-shm` — a stale log replayed onto the restored copy would corrupt it again — and `initialize` then brings
  the restored file to the current schema. A failure before the rename leaves the database exactly as it was.
- **`integrity-check`** is `db.check_database_integrity`, and the GUI's `maintenance.integrity_check` family runs it
  too.

## Retention

The Engine keeps the data directory bounded ([ADR 0015](adr/0015-engine.md) §7). The daily `maintenance` schedule
(`15 3 * * *`, a global schedule like `model_sync`) runs the pass, and `maintenance prune` runs it by hand. Every
limit is a positive integer in `[retention]` of `config.toml`; a value that is not one is refused (exit **2**) rather
than silently replaced by the default, and so is a key the section does not have. A `config.toml` that cannot be read
fails the `maintenance` job (no retry, the reason named) and `maintenance prune` (exit **2**): the built-in limits are
shorter than the ones a user may have configured, so falling back to them would delete data the user meant to keep.

| Key | Default | What it keeps |
|---|---|---|
| `reports_per_project` | 20 | the newest report directories per project |
| `log_days` | 30 | `logs/**` files and the rotated JSONL event logs (the live `audit-events.jsonl` is renamed to `audit-events-<stamp>.jsonl` by UTC month or past 32 MiB before the rule runs, so it can age out) |
| `record_days` | 180 | `audit_events`, `model_dispatches`, `advisor_turns`, `program_check_runs`, delivered or failed `notification_outbox` rows, the `quota_samples` the dashboard's forecast is measured from, the `embedding_cache` vectors (dated by `created_at`), the `learning_rules` (dated by `last_dismissed_at`, or `created_at` when a rule has no dismissal), the `learning_tombstones` (dated by `created_at`), and the history rows: finished `engine_jobs` nothing still points to, the advisor turns' revoked or expired `mcp_clients`, settled `advisor_permission_requests`, leaked `advisor_turn_context`, `embedding_remote_usage`, `model_list_changes` and `model_reviews` (the newest 20 always kept) |
| `backups` | 10 | the newest database backups |
| `quarantine_days` | 30 | quarantine bundles, and the file snapshots of an execution that is not active |
| `test_image_days` | 30 | unused `agimaestro-test/*` images |
| `runtime_signature_days` | 30 | scrubbed `runtime_signatures` rows (dated by `last_seen_at`), the `runtime_watches` of those signatures (dated by `updated_at`), and the sandbox's own `sandbox_log_signatures` (dated by `last_seen_at`) |
| — | — | `benchmark_measurements`: the `PERF-BENCH` measurements, dated by `created_at` and pruned by `record_days` (see [benchmarks.md](benchmarks.md)) |
| — | — | `runtime_contexts`: every project's declared runtime context, kept while the project exists (no limit prunes it); the labelled containers, networks, volumes and snapshot directories of a context whose owner is gone are swept |

```toml
[retention]
reports_per_project = 20
log_days = 30
record_days = 180
backups = 10
quarantine_days = 30
test_image_days = 30
runtime_signature_days = 30

[runtime]
keep_samples = false # keep one scrubbed, truncated (300-char) sample per signature when true
gone_after_days = 7  # a pull this long after the merge may declare an absent signature gone (1-365)
watch_max_days = 60  # a delivered fix that never merges keeps its watch active this long (1-365)

[maintenance]
osv_refresh = true   # refresh the OSV databases older than a day, for the ecosystems the projects' lockfiles need
tools_check = true   # fire TOOL_IMAGE_MISSING once per missing pinned image (never pulls)

[learning]
auto_suppress = true # false turns the automatic suppression off for every project (a strict boolean)

[benchmark]
lock_wait_seconds = 600 # how long a job waits for the other running jobs before it parks (30-3600)
```

**Never pruned:**

- a report whose run still has undecided findings (`lifecycle = 'OPEN'`), an active execution (`PREFLIGHT`,
  `RUNNING` or `VERIFYING`), a delivery that is `QUEUED`, `RUNNING` or `PR_OPEN` (the execution row is already
  `COMPLETED` while the pull request waits for CI), or a run in a non-final audit status (`PREFLIGHT`,
  `PRIMARY_AUDIT_RUNNING`, `DISPATCHED`, `ANALYZING`, `VERIFICATION_PENDING`, `VERIFICATION_DISPATCHING`,
  `VERIFICATION_RUNNING`, `EVIDENCE_VALIDATION`, `READY_FOR_REVIEW`, `PENDING_APPROVAL`, `EXECUTING`);
- the newest database backup, whatever the limit says;
- `audit_quality_metrics` and `model_benchmark_runs`, which routing reads;
- the discovery snapshots, whose own limit of 20 stays where it is (`discovery.MAX_SNAPSHOTS`);
- anything younger than its limit;
- a path outside its own directory: every candidate is resolved and checked to stay inside `reports/`, `logs/`,
  `backups/database/` or `quarantine/`, and a link is never followed out of it (a symlink or a Windows junction under
  `logs/` is skipped, so its target survives). A link anywhere between the candidate and its root refuses the
  candidate too, and a stored `audit_runs.report_path` with a `..` component is never a candidate;
- a report candidate that is not one directory of one run: it must resolve to a direct child of `reports/`, and it is
  refused when it is, or holds, the report of a run the pass keeps or protects;
- a pinned tool image, which the program never removes;
- the file snapshots of an active execution (`checkpoints/<exec_id>/`, which a finalized execution removes itself),
  and the working directory of an advisor turn that is still running (its own token is neither revoked nor expired).

**A deleted report directory leaves its run row alone.** `audit_runs.report_path` keeps naming the directory that was
deleted, so the run stays in the database and the API answers **404** for its report: the report is gone, the record
of the audit is not.

**The database deletions run in batches inside `BEGIN IMMEDIATE`**, one short transaction per batch, so the Engine,
its children, the CLI and MCP keep ADR 0005's guarantees while a large table is pruned. Every non-dry pass then runs
`PRAGMA wal_checkpoint(TRUNCATE)`, which folds the write-ahead log back into the database and empties it, whether or
not a row was deleted.

**Test images** are the cached dependency images of the container test runner (`agimaestro-test/<project>:<digest>`).
An image is a candidate when its repository is `agimaestro-test/...`, it is older than `test_image_days`, and no
execution in that window used it (`execution_runs.tests_json` and `execution_runs.baseline_tests_json` record the
image the tests ran in, and one image id may carry several tags: the image is kept when any of them was used). Its
creation time is read with the offset `docker image ls` prints, and an image whose age cannot be read is kept. It is
removed with `docker image rm <id>` through the runtime `ci_check.docker_runtime` reports, never with
`docker prune -a`; without a runtime the whole category is skipped and the document says so.

**The `maintenance` kind** runs `backup`, `prune`, `tools_check` and `osv_refresh` in order, records each as a step
(`backup`, `prune`, `tools`, `osv`) and records one `MAINTENANCE_DONE` event with the counts. The `backup` step takes
a verified backup (`db.backup_and_verify`) when the newest one under `backups/database` is older than 20 hours, and
records `CREATED`, `SKIPPED` or `FAILED` in the result: a failed backup is reported there and keeps the `backups`
limit out of that run, so a disk that cannot hold a new backup never loses an old one. `tools_check` fires `TOOL_IMAGE_MISSING`
once per missing pinned image and never pulls; an image that already has that notification with no later "seen
present" record is not reported again, so the daily job does not repeat itself every day, and a probe that fails is a
structured error in the result rather than an exception. `osv_refresh` refreshes the OSV databases older than a day
for the ecosystems the enabled projects' lockfiles need, through the existing download path; a failure is reported in
the result and never raised, so an audit still runs offline against an older database, and a refresh that failed
while a valid older zip exists is a failure too, with the zip it fell back to named.

- **`maintenance prune [--dry-run] [--json]`** applies the limits in the foreground and prints what it deleted, or
  what it would delete. `--dry-run` deletes nothing and runs no checkpoint. The document carries one block per
  category (`reports`, `logs`, `records`, `history`, `quota_samples`, `runtime_signatures`, `runtime_watches`,
  `embedding_cache`, `learning_rules`, `learning_tombstones`, `backups`, `quarantine`, `checkpoints`,
  `advisor_turns`, `test_images`), each with its `count`, its `bytes` and the `items` it deleted, plus the totals,
  the `events_log` rotation and the `checkpoint`'s outcome. A backup step that failed in the same job run leaves
  `backups` unpruned, with its `skipped` reason.
- **`schedule enable|disable|set --global maintenance`** manages the daily schedule exactly as `--global model_sync`
  does; the sync never re-enables a schedule the user disabled.

## Runtime signals

Runtime signals ([ADR 0016](adr/0016-additions.md) §3, [runtime-signals.md](runtime-signals.md)) read bounded log
windows in memory, scrub secrets and personal data, extract deduplicated signatures into `runtime_signatures` and
discard raw lines immediately. `INFRA-RUNTIME` is a catalog enrichment (`kind: "enrichment"`): it produces no
findings of its own.

- **`runtime add --project <key> --source <docker:name|command:argv|file:path>`** (human-only: interactive terminal,
  typed confirmation, refused under `AGI_MAESTRO_ROLE=advisor`, never over MCP or the HTTP API). Shows what is read,
  how often (with the project's audit and on demand, never continuously), where results go, and states that the
  application's end users have not consented to anything. An argument that contains spaces is quoted with double
  quotes (`command:tail -n 100 "C:\Program Files\app\app.log"`). Refuses shells, wrapper programs that run another
  program (`env`, `xargs`, `timeout`, `sudo`, ...), scripting interpreters with inline-code flags, credential-bearing
  arguments, symlinks/FIFOs/devices and invalid Docker names. The work after the confirmation is
  `runtime_signals.add_source`, which the GUI's `runtime.add` family runs too (ADR 0019 §2.1); the gate, the printed
  plan and the typed confirmation stay here.
- **`runtime remove --project <key> --id <source_id>`** (human-only: interactive terminal and typed confirmation).
  Removes a configured source from the project. The work after the confirmation is `runtime_signals.remove_source`,
  which the GUI's `runtime.remove` family runs too (ADR 0019 §2.1).
- **`runtime list [--project <key>] [--json]`** (read-only). Lists configured runtime sources, their last pull
  status and the project's model exposure.
- **`runtime pull --project <key> [--json]`** pulls configured sources on demand in memory and upserts scrubbed
  signatures into `runtime_signatures`. The Engine's `audit` job also runs this step (`runtime_signals`) when the
  project has sources configured, once the weekly gate has decided the audit will run: a skipped scheduled audit (no
  changes, a report awaiting review) reads no logs. A failing source is recorded as `RUNTIME_SIGNAL_PULL_FAILED`
  without raw output and never fails the audit. The pull also records the after-deploy watches: whether a delivered
  fix's commit reached the default branch (`RUNTIME_WATCH_MERGED`) and whether its signature is gone
  (`RUNTIME_WATCH_GONE`). While a merged fix is still being watched, the pull runs even when the audit answers
  `NO_CHANGES`. It is `runtime_signals.pull_project_sources`, which the GUI's Routine family `runtime.pull` runs too
  (ADR 0019 §2.2).
- **`runtime exposure --project <key> none|local|all`** (human-only: interactive terminal, typed confirmation, refused
  under `AGI_MAESTRO_ROLE=advisor`, never over MCP or the HTTP API). Sets whether the scrubbed runtime templates may be
  added to a model's prompt: `none` (the default) never, `local` only for a candidate whose backend is verified
  loopback (`Capabilities.local`, which only the Ollama backend sets), `all` for every candidate. The templates are
  added per candidate through the dispatch task's `prompt_for`, wrapped as untrusted data, so a fallback to a remote
  candidate never carries them. `project-settings show` and the MCP `agimaestro_project_settings` tool report the
  stored value read-only. The work after the confirmation is `runtime_signals.set_exposure`, which the GUI's
  `runtime.exposure` family runs too (ADR 0019 §2.1).

Configuration in `config.toml`:

- `[runtime] keep_samples = false` (default): no sample line is stored in `runtime_signatures`. Setting
  `keep_samples = true` stores one scrubbed, truncated (at most 300 characters) sample per signature. The key is a
  strict boolean: any other value, and any key `[runtime]` does not have, refuses to load with the reason (exit
  **2**), like `[retention]`.
- `[runtime] gone_after_days = 7` (default): a signature absent from every pull since `max(merged_at,
  last_present_at)` is declared gone only once a pull is taken this many days or more after that moment. A whole
  number between 1 and 365; anything else refuses to load (exit **2**).
- `[runtime] watch_max_days = 60` (default): a delivered fix that has not reached the default branch yet keeps its
  watch active (so a `NO_CHANGES` audit still pulls to detect the merge) for this many days after the watch was
  created. A whole number between 1 and 365; anything else refuses to load (exit **2**).
- `[retention] runtime_signature_days = 30` (default): `maintenance prune` removes signatures not seen within this
  many days, and the watches of those signatures with them.

## The runtime context

The runtime context ([ADR 0017](adr/0017-runtime-context.md) §1, [runtime-context.md](runtime-context.md)) declares
how the repository's own application starts, so `UI-RUNTIME` and `PERF-BENCH` can reach it inside the container
sandbox. `set`, `show` and `remove` build and store the declaration; `check` starts it once, in the sandbox, and tears
it down. No check uses the sandbox yet.

`agimaestro context --project <key>` keeps printing the project's metadata (the `agimaestro_get_context`
document); `set`, `show`, `remove` and `check` are the runtime context's subcommands.

- **`context set --project <key> [--compose FILE --service NAME] [--image IMG] [--port N] [--ready-path P]
  [--start-timeout S] [--env KEY=VALUE]... [--argv TOKENS...]`** (human-only: interactive terminal, typed
  confirmation, refused under `AGI_MAESTRO_ROLE=advisor`, never over MCP or the HTTP API). It checks the terminal and
  the advisor role **before** it resolves an image or reads anything, then builds the declaration, prints the plan the
  consent shows (every image with its local image ID, the argv or each started service, the port, the readiness
  settings, the environment and the caps, and the sentence that the repository's code runs in the sandbox), asks for
  the typed confirmation `context set <key>`, stores it and prints the stored document. `--argv` takes the rest of the
  command line and must be last; it is required in image mode, and `--image`, `--argv` and `--env` are refused in
  compose mode. The image defaults to the project's `test_image`. A missing image refuses the declaration
  (`image "x" is not present locally; build or pull it yourself first, nothing is pulled`), and so does Docker being
  unreachable: nothing is ever pulled or built. Under `--json` the plan goes to stderr, so stdout is exactly one JSON
  document. The work after the confirmation is `cli.save_runtime_context` — the declaration, its pins and the
  `RUNTIME_CONTEXT_SET` event — which the GUI's `context.set` family runs too (ADR 0019 §2.1); the gate, the printed
  plan and the typed confirmation stay here.
- **`context show [--project <key>] [--json] [--check-images]`** (read-only) prints the document the MCP read tool
  `agimaestro_runtime_context` and `GET /api/v1/context` return: per project the stored declaration, the pins (the
  compose file's SHA-256 and each image's local `sha256:` ID), who approved it and when, and `state` — `none`,
  `ready`, or `stale` with the reasons. The stale reason is exactly `context approval stale; run agimaestro context
  set --project <key>` plus the cause. Only the compose file's pin is checked by default (`images_checked: false`);
  `--check-images` asks Docker for each image's ID too.
- **`context remove --project <key>`** (human-only: interactive terminal and the typed confirmation
  `context remove <key>`). The work after the confirmation is `cli.remove_runtime_context` — the row and the
  `RUNTIME_CONTEXT_REMOVED` event — which the GUI's `context.remove` family runs too (ADR 0019 §2.1).
- **`context check --project <key> [--json]`** (human-only: interactive terminal, typed confirmation, refused under
  `AGI_MAESTRO_ROLE=advisor`, never over MCP or the HTTP API). It checks the terminal and the advisor role first, loads
  the stored declaration, prints the same plan `context set` shows, and asks for the typed confirmation
  `context check <key>`. Docker 28.0 or newer is required: the sandbox's network is `--internal` with gateway mode
  `isolated`, and an older Docker is the document's `reason` before any container is started. It then exports the
  project's `HEAD` commit into `<home>/runtime-contexts/<context_id>/snapshot`, starts the application in the hardened
  sandbox, waits for readiness, collects the log templates, tears everything down and prints
  `{"project", "commit", "context_id", "ready", "reason", "seconds_to_ready", "log_templates", "teardown"}`. A stale
  declaration, a missing image, a missing probe image, Docker being unreachable, an application that crashes or one
  that never becomes ready is the document's `reason`, and the teardown still runs. Under `--json` that is one
  document on stdout and the progress goes to stderr. It stores no signature: the templates are printed, never
  written to `sandbox_log_signatures`. The work after the confirmation is `cli.check_runtime_context` — the commit,
  the sandbox, the readiness probe, the log templates and the teardown — which the GUI's `context.check` family runs
  too, as a `context_check` Engine job (ADR 0019 §2.1); the gate, the printed plan and the typed confirmation stay
  here.

The compose file is an allowlist, parsed by the program itself and never handed to `docker compose`: only `services`
and `volumes` at the top level (a top-level `version` and `name` are accepted and ignored), only `image`, `command`,
`entrypoint`, `working_dir`, `environment`, `depends_on`, `healthcheck`, `expose`, `ports` and `volumes` per service,
no `${VAR}` interpolation and no implicit `.env`, no bind mount and no Docker socket, at most 5 services in the
started set. Any other key refuses the declaration and names the key and its service. The YAML reader is a strict
subset parser: anchors, aliases, tags, merge keys, complex keys, a second document and a nested flow collection are
refused with the construct and the line. [runtime-context.md](runtime-context.md) lists the whole subset and the whole
allowlist.

## Benchmarks and UI flows

`PERF-BENCH` and `UI-RUNTIME` ([ADR 0017](adr/0017-runtime-context.md) §2-§3, [benchmarks.md](benchmarks.md)) read
their declarations from two sources: the owner's `[[benchmarks]]` and `[[ui_flows]]` in `config.toml`, each with a
required `project` key, and the repository's `.agimaestro.toml`, which is repository content and therefore used only
after `rubrics approve` pinned the file's sha256. An owner entry overrides a repository entry of the same `name`.

- **`bench list [--project K] [--json]`** (read-only) prints the document the MCP read tool `agimaestro_benchmarks`
  and `GET /api/v1/benchmarks` return: per project the benchmarks (name, argv, parser, metric, unit, direction, budget,
  timeout, `needs_app`) and the UI flows (name, start, steps, timeout) with the `source` each came from, the entries
  that were refused with the reason, the repository's approval state (`absent`, `pending`, `changed` or `approved`),
  each source's counts, and the latest measurements with their status and reason (at most 20 per project).
- **The approval is the rubrics'.** `rubrics approve --project K` prints every benchmark's argv and every flow's step
  and states that the sandbox will execute them inside the project's runtime context; a file whose only content is
  benchmarks and/or flows is approvable. `rubrics revoke` clears the pin, and the repository's entries stop being used
  with it.
- **`[benchmark] lock_wait_seconds`** (default 600, 30..3600) is how long a job that needs the measurement lock waits
  for the other running jobs before it releases the lock and parks `WAITING`. A `[benchmark]` section that cannot be
  read is a bad setting: `bench list` refuses with exit **2** and names the key, exactly as `maintenance prune` does
  for `[retention]`.
- **`bench run --project K [--name N]... [--json]`** (human-only: an interactive terminal, a typed confirmation,
  refused under `AGI_MAESTRO_ROLE=advisor`, never over MCP or the HTTP API) measures the declared benchmarks in the
  sandbox. The advisor refusal and the terminal check come before anything else; then it prints the plan — every
  benchmark's argv with the export flag the measurement appends, the image ID, `needs_app`, the base and the head
  commits — and the sentence `The repository's code will run inside the container sandbox.`; then it asks for the
  typed confirmation `bench run <key>`; then it measures in the foreground with this process as the owner. `--json`
  prints one document on stdout and keeps the progress on stderr. A project with no runtime context is refused with
  exit **2** before anything runs; a stale one measures nothing and reports every benchmark `unmeasured` with the
  reason. The work after the confirmation is `cli.measure_benchmarks`, which the GUI's `bench.run` family runs too, as
  a `bench_run` Engine job (ADR 0019 §2.1); the gate, the printed plan and the typed confirmation stay here.
- **The audit runs it too.** A run whose profile lists `PERF-BENCH` in its program checks (`pre-release`, or any
  profile with `--checks +PERF-BENCH`) measures the project right after its deterministic tools, and its measurements
  become E1 findings at finalization ([benchmarks.md](benchmarks.md#the-audit)). A missing runtime context, a project
  that declares no benchmark, a busy measurement lock and any error are the reason the check was skipped, recorded in
  the report's scope; an audit is never held for a measurement.
- **`UI-RUNTIME` runs in the audit too.** A run whose profile lists `UI-RUNTIME` in its program checks
  (`pre-release`, or any profile with `--checks +UI-RUNTIME`) starts the project's application in the sandbox right
  after the benchmarks, crawls it and drives its declared flows in the browser container, and its hits become E1
  findings at finalization ([runtime-context.md](runtime-context.md#ui-runtime)). A missing runtime context, a missing
  browser image or asset, a stale declaration and any error are the reason the check was skipped, recorded in the
  report's scope; an error never fails the audit. The check has no command of its own: `context check` exercises the
  sandbox, and the audit is where the browser runs. A 5xx or a page error whose location the application's own log
  frames verify is a located finding (`findings show` prints its file and line) and the repair loop may fix it; a fix
  is accepted only when the recheck runs the finding's pages and flows again and the hit is gone with no new hit of the
  same rule ([runtime-context.md](runtime-context.md#the-recheck)).

## The browser image and its assets

`agimaestro tools pull --tool playwright` downloads the pinned Playwright image and its assets
([ADR 0017](adr/0017-runtime-context.md) §2, [runtime-context.md](runtime-context.md#the-browser-image-and-its-assets)).
It is human-only: an interactive terminal, a typed confirmation, refused under `AGI_MAESTRO_ROLE=advisor`, never over
MCP and never over the HTTP API. Nothing is downloaded before the confirmation, and the consent states the image's size
(about 1050 MB) and every asset still to download (missing, or not matching its pin) with its name, version, platform
and source host; an asset already in the cache and matching its pin is not downloaded again and is not listed. An asset that is missing or does not
match its pin is downloaded only after that consent too, even when every image is already present: the confirmation is
`pull N tool image(s)` when an image is missing, and `download N pinned asset(s)` when only assets are.

- **The image** is pulled by its digest reference, never by a tag, and kept by the holder container
  `agimaestro-keep-playwright`, which mounts the site volume read-only. A holder of that name without the volume, or
  from another image, is removed with `docker rm` and created again.
- **The assets** are downloaded over HTTPS from the exact URLs `tools.json` pins, capped at 16 MB each, and checked
  against their SHA-256. The axe-core tarball's member (`package/axe.min.js`) is read with `tarfile` — it must be a
  regular file, and nothing else is extracted to disk — and checked against its own SHA-256. A mismatch deletes what
  was written and fails with both digests. The files live in `<home>/cache/assets/<name>-<version>/`, which retention
  never prunes.
- **The site volume.** The platform's wheels (the Docker server's architecture: `amd64` or `arm64`) are extracted into
  a host staging directory and copied into the named volume `agimaestro-asset-playwright-py-1.65.3` by one helper run
  of the pinned image with no network and no capability. A manifest of every file's SHA-256 is kept in the program's
  cache, and every `UI-RUNTIME` run re-hashes the volume against it before the browser starts. Once the new volume is
  ready, the older volumes labelled `agimaestro.asset=playwright-py` that no container uses are removed, and the pull
  reports what it removed.
- **`tools status`** reports each asset's presence next to its image, and `maintenance.tools_check` reports the image
  or an asset as missing only when an enabled project has a runtime context.

## Embedding-based matching

Embedding-based matching ([ADR 0016](adr/0016-additions.md) §4, [matching.md](matching.md)) does three things: it
folds an agent finding and a tool hit on the same defect into one finding that keeps both sources (the phase 5 gate's
cross-source dedup follow-up), it matches a finding across runs when its fingerprint drifted, and it groups similar
findings for the learning of §5.

- **`embeddings set`** (human-only: interactive terminal, a typed answer, refused under `AGI_MAESTRO_ROLE=advisor`,
  never over MCP or the HTTP API). It asks the one question: "For your data's safety, shall a small local model do
  this?" `yes` records `local`; `no` records `deterministic`. Before the answer it prints exactly what a `yes` would
  download: the Ollama installer or archive (name, version, size when published, source URL) when no runtime is
  present, and the chosen model (`name:tag`, size, license). **The answer is the consent**: nothing is downloaded,
  installed or pulled before it. A `yes` then installs Ollama when no runtime is present, starts an installed binary
  whose API is stopped (never installing again), pulls the chosen model unless it is already installed and verified
  against its pinned digest — the check the question's own preview makes, so a verified model is never pulled again
  and a `:latest` tag that moved upstream is never overwritten — and verifies its digest against the pinned one; when
  any step fails, the answer is still recorded and matching falls back to the deterministic method with the
  reason, which the returned document carries under `reason` and `notice` (also under `--json`). The answer is stored
  in the program's own `app_settings` table under `embedding_provider`, the verified model under `embedding_model`,
  and `embeddings set` asks the question once, while it is unanswered (`setup` no longer asks it: the first start
  offers no download). The work after the answer is one shared function,
  `cli.apply_embedding_choice`, which the GUI's `embeddings.set` family runs too (ADR 0019 §2.1); the question and the
  gate stay in the command.
- **`embeddings set --remote <name>`** (human-only, the same gate) selects the remote provider the owner configured
  instead of asking the local question (ADR 0021 §1). It prints the provider, its model and its host, says what leaves
  the machine, and asks for a typed confirmation (`remote <name>`). A provider that is not configured, or whose key
  file is gone, is refused before anything is recorded. The program never selects `remote` itself.
- **`embeddings provider add --name <name> --preset <preset> [--account <id>] [--address <url>] [--model <m>]
  [--daily-limit <n>]`** (human-only) adds a remote provider: it embeds two fixed probe texts, prints the vector's size
  and the time the call took, measures the interchangeability with the local model when the two are the same family,
  says what leaves the machine, and asks for a typed confirmation (`add <name>`). **The key is never an argument**: it
  is read from `AGI_MAESTRO_EMBEDDINGS_KEY`, or from stdin without echo, the way the webhook's address is read, so it
  is never in the process table or the shell's history. It is written to
  `<data directory>/secrets/embeddings-<name>.key`, readable by the owner only, and it is never printed. The record
  goes to `[embeddings.remote]` of `config.toml`, and the choice becomes `remote`. The `embeddings_reembed` job is
  queued unless the provider was measured interchangeable with the local model, whose cache it then shares.
- **`embeddings provider remove [--name <name>]`** (human-only) deletes the key file and the record and returns the
  choice to `local`, queueing the `embeddings_reembed` job for the local model when the two were separate models.
- **`embeddings show [--json]`** (read-only) prints the stored choice, what matching actually uses, the notice, and the
  configured provider's record — its name, preset, model, host, whether its key file is there, the requests it made
  today against its daily limit, and whether it is interchangeable with the local model. `status` (and `status --json`,
  `agimaestro_get_status`, `GET /api/v1/status`) carries the same document under `embeddings`: `choice`, `answered`,
  `provider`, `model`, `method`, `notice`, `reason`, `set_command` and `remote`. An unanswered choice reads as
  `deterministic` with the notice that `agimaestro embeddings set` can change it; a `local` or `remote` answer that fell
  back carries the reason in `notice` and `reason` (no runtime, no model that fits this machine, a pulled model whose
  digest is not the pinned one, no configured provider, a missing key file, or a daily limit already reached).
- **`findings unmerge <finding_id>`** (human-only: interactive terminal, typed confirmation, refused under the advisor
  role, never over MCP or the HTTP API) splits a merge back into its sources. Every source the survivor's flattened
  `merged_sources_json` lists — including the ones that came through a nested merge — becomes its own finding again
  with the lifecycle, the execution eligibility, the evidence class, the tool evidence and the repro it had before it
  was first merged into anything, and every pair among them is recorded in `finding_merge_splits`, so the next
  finalization never merges them again. A finding that is not a merge is refused.

**What the merge does.** At finalization, after the tool findings were upserted, two findings of the run's current set
merge when they are in the same file, their line ranges overlap or are at most 5 lines apart, and either their check
families match or their similarity is at or above the provider's threshold: `MERGE_THRESHOLD` (0.30) for the
deterministic method, `MERGE_THRESHOLD_LOCAL` (0.80) for the local model's cosine. Both are calibrated by the tests.
A cross-source pair (a tool hit and an agent finding of the run) matches on the family alone; a drifted fingerprint
is two agent findings of different runs, and there the similarity has to reach the threshold too. Exactly one side is
a tool finding and the other an agent finding, or both are agent findings of different runs (a drifted fingerprint).
Two tool hits never merge, and neither does an advisory (E4). The merged finding keeps the tool's
`tool_evidence_json` (so the tool recheck still runs), the agent's E2 source (so E3 repro-first stays possible) and
the stronger evidence class for display (E3 > E2 > E1 > E4). The other row is archived and marked
`merged_into_finding_id`; both fingerprints become aliases of the survivor in `finding_aliases`, so a later run that
produces either one matches the survivor instead of creating a new finding. A drift onto a `RESOLVED` finding
reopens it (`REGRESSION_REOPENED`), keeping its id and its decisions, and a drift onto a `DISMISSED` or `SUPPRESSED`
one reopens it on a changed file blob or evidence (`DISMISSED_REOPENED_MATERIAL_CHANGE`,
`SUPPRESSED_REOPENED_MATERIAL_CHANGE`). A drift also moves the new run's verification lineage and location onto the
survivor (`run_id`, `verification_run_id`, `verified_by_run_id`, the verifier's conversation, the snapshot, the line
range and the evidence), so `authorize-execution` can authorize the fix the new run verified. `merge_method`
(`family`, `similarity` or `fingerprint_drift`) is recorded on the finding, shown in the review report
(`- **Merged:** ...`), returned by `findings` and carried as the SARIF property `merge_method`; the run's
`stats` name the provider that matched under `match_provider`.

**The repair gates read the sources, not the class.** The tool recheck runs when the finding has `tool_evidence_json`,
and E3 repro-first is possible when it has an agent E2 source, whatever the display class says. The tool recheck and
`_resolve_gone_tool_findings` read the tool's own `check_id` and fingerprint from `tool_evidence_json` and count the
finding's aliases as its own, because a merge may have joined two check families.

**The cache.** `embedding_cache` is keyed by `(provider, model, text_hash)` and stores the vector, never the text. The
deterministic provider skips it (its shingle sets are recomputed in microseconds); the local model provider fills it,
keyed by `<name:tag>@<manifest digest>`, so a model change and a digest change both miss. `maintenance prune` removes
the rows older than `[retention] record_days`.

**The local model.** A `yes` chooses from a pinned registry (`bge-m3:567m`, `mxbai-embed-large:335m`,
`nomic-embed-text:latest`, `granite-embedding:30m`, `all-minilm:22m`) by the machine's memory and free disk, installs
Ollama without administrator rights when no runtime is present and no binary is installed (winget or the official
installer on Windows, the pinned amd64 archive into `~/.local/share/agi-maestro/ollama` on Linux, Homebrew on macOS),
pulls the model and verifies its manifest digest. Every download is HTTPS on `github.com` only, capped, and checked
against a pinned sha256; an asset without a pinned checksum is refused. The registry, the consent text and the exact
sources are in [matching.md](matching.md#the-provider-choice).

## Learning from decisions

Learning from decisions ([ADR 0016](adr/0016-additions.md) §5, [learning.md](learning.md)) changes what the user sees
without a prompt: a finding's rank follows the project's history of its check and similar-finding group, a pattern the
user dismissed at least three times over at least two runs and never applied is suppressed automatically, and the
verified-fix success of a check family and writer model orders the repair candidates.

- **`learning rules [--project <key>] [--json]`** (read-only) prints every rule with its check, its exact file, its
  group id, its dismissals, its distinct runs, its applies, its expiry and whether it is active, the tombstones an
  undo left, whether the automatic suppression is on, and the **routing table**: the verified-fix success per check
  family and writer model, with the pairs under five samples marked as keeping their routing order. The MCP read tool
  `agimaestro_learning_rules` and `GET /api/v1/learning/rules` build from the same function, so the three never
  disagree. `status` (and `status --json`, `agimaestro_get_status`, `GET /api/v1/status`) carries a summary under
  `learning`: the switch, the rule count, the active count, the suppressed findings and the tombstone count.
- **`learning undo <rule_id>`** (human-only: interactive terminal, typed confirmation, refused under
  `AGI_MAESTRO_ROLE=advisor`, never over MCP or the HTTP API) reopens the rule's current findings at once — lifecycle
  back to `OPEN`, `suppression_rule_id` cleared, execution eligibility restored from the finding's own verification
  state, and a `finding_history` row for each — and tombstones the pattern, so the same dismissals never learn it
  again.
- **`learning disable [--project <key>]`** and **`learning enable [--project <key>]`** (human-only: the same gate)
  store the switch in the program's own `app_settings` table, globally or for one project. A stored answer wins over
  `[learning] auto_suppress`, because it is what a human typed in a terminal.

**The channel.** `decisions.channel` is `terminal` (the CLI with a TTY), `chat` (a registered MCP chat client, from its
token's client kind), `advisor` (the advisor's own `advisor-session` token), `policy` (the auto-apply policy) or
`unknown` (a CLI without a terminal, a library caller, a row written before the column existed). The server sets it
from the calling context, never from the caller's arguments, and learning counts only `terminal` and `chat`, and never
a `LEGACY-*` check.

**A pattern** is `(project, check id, exact file path, similar-finding group)`, never a glob over many files. The group
reuses §4's similarity: a finding joins a pattern's group when its similarity to the pattern's exemplar is at or above
the active provider's threshold. The exemplar is the title, the check and the file, never the snippet, so a code
change never moves a group.

**A rule** suppresses when the user dismissed matching findings at least 3 times over at least 2 distinct runs and
never applied one. It expires after 90 days without a new matching dismissal. `undo` tombstones the pattern.

**The ranking.** A finding's learned score is the smoothed rate at which the user applied its check and its
similar-finding group, `(applies + a·p) / (applies + dismissals + a)`, with `a = 5`. `p` is the global prior over
every project's decisions for the check, and it applies alone until the project has 10 decisions for that check; from
then on the project's own rate is the prior. `findings`, `agimaestro_list_findings` and `GET /api/v1/findings` order
by severity first, then the score, then confidence, runtime evidence and id, and every listed finding carries
`learned_rank` with the score, its basis (`project` or `global`) and its sample counts. The severity is the first
key, so the score never crosses a severity band: a CRITICAL finding, and a finding with runtime signals, stay in
their band. The review report's defects follow the same order; the SARIF document keeps its own deterministic
severity/file/line order.

**The routing.** Verified-fix success is aggregated by check family and writer model from `finding_repair_records`
(`status = 'VERIFIED'` is a success; a give-up is attributed to the model that last tried). A pair with at least 5
samples orders the repair candidates, a higher success rate first, and a tie or a pair under 5 samples keeps the
routing decision's order. It is a measurement, never a ban: no candidate is removed.

**Applying a rule.** At finalization, after the merge pass, a matching finding is still created, with lifecycle
`SUPPRESSED` and `suppression_rule_id`. It is not a defect: the review report lists it in `## 7. Suppressed by a
Learning Rule`, the SARIF document carries a `suppressions` entry whose justification names the rule and the undo
command, and `findings`/`agimaestro_list_findings` show it only with `include_dismissed`. These are never suppressed:
any `SEC-SECRETS` finding, any CRITICAL, any HIGH of a `SEC-*` check or of `INFRA-CI-SECURITY`, a finding with runtime
signals, and a finding of a check a repository or user rubric added, enabled or supplied text for
(`findings.rubric_source`). A material change of the code at the location reopens a `SUPPRESSED` finding by the same
rule as a manual dismissal (`SUPPRESSED_REOPENED_MATERIAL_CHANGE`), and it stays open for that run: the rule never
suppresses the evidence it just lost, only a new matching dismissal by a human can. The tool upsert keeps a suppressed
tool finding's lifecycle instead of resetting it to `OPEN`.

**Configuration.** `[learning] auto_suppress = true` (default) is the switch; it is a strict boolean, and a key
`[learning]` does not have refuses to load with the reason (exit **2**), like `[retention]`: the `learning` commands
validate the section before they do anything, so a typo is named instead of silently keeping the suppression on. A
`[learning]` section that cannot be read never blocks a finalization: the suppression stays off and the run's stats
carry the reason under `learning_notice`. `maintenance prune` removes the rules and the tombstones older than
`[retention] record_days`.

## The first start

`setup [--yes]` is the first start in one command: six short steps in one conversation, with every question explaining
what each answer does and marking the recommendation so Enter takes it. It needs an interactive terminal and refuses
under the advisor (exit **3**), like every human-only step it contains. It is safe to run again: a finished
installation says what is already set and asks only whether to change the advisor (`Change it? [y/N]`).

1. **AGENT CLIs.** Discovers the installed CLIs and prints a compact 80-column table: version, status (signed in, not
   signed in, found, or not installed), and plan when known. For a CLI that is not signed in it prints the sign-in
   command. With no agent CLI installed it prints where each one comes from and exits **3**.
2. **ADVISOR.** Explains in one sentence what the advisor does, then prints a numbered list (one line per CLI: login
   and plan, tightest quota window per pool or `quota unknown`, and up to three model names or a model count). It
   recommends one candidate — never a free plan and never under 10% left in its tightest window while another candidate
   exists, preferring per-run MCP attachment (`McpAttach.FLAG`) over registration, then signed-in over unknown, then
   more quota left, then name — and asks one question for the CLI and one for the model (with a recommended default).
   The choice writes `[advisor]` to `config.toml` immediately with no extra confirmation, and prints where to change it
   later (GUI: Settings > Advisor, or `agimaestro advisor set`). For `agy` and `vibe`, it offers MCP registration,
   naming that CLI's settings file and explaining what yes and no do; if an entry for another installation already
   exists there, it says so and recommends no. An advisor already set and still a candidate asks `Change it? [y/N]`.
3. **ROUTING TABLE.** Starts `model_measure` in the background without asking (`dedupe_key = models:measure`), saying
   that it takes one short advisor turn (~5,000 tokens) or uses the published ranking when no advisor is set.
4. **ENGINE.** Starts the Engine (`runner.ensure_engine`) and says in one sentence what it is.
5. **START AT LOGIN.** The only yes/no question for most users: explains what `yes` (recommended, default) and `no`
   do. If a login entry already exists for this installation, it says so and asks nothing. If a login entry belongs to
   another installation, it names that data directory, warns that `yes` would replace it, and makes `no` the default
   and recommendation. `--yes` never takes this step automatically.
6. **GUI.** Opens the GUI's first-visit link (`<url>#setup=<token>`) without asking and prints the address.

Matching of findings is settled silently (local Ollama model when already pulled, otherwise the deterministic default)
and reported in `--json` and as one line in the summary. Adding a project and running the first audit are left for
after setup: the final screen summarizes what was set up and prints **What now** (choose a password in the browser,
add a project in **Projects > Add project**, start the first audit — or `agimaestro register` inside the project's
folder and `agimaestro audit-now` from a terminal).

A step that fails is recorded `FAILED` with its reason and the rest continue; only step 1 stops the wizard (exit **3**).
Ctrl+C prints what is already saved and the remaining steps with their commands, then exits **130**. Under `--json`,
stdout is one document carrying `steps`, `advisor`, `path`, `mcp_registration`, `embeddings`, `projects` (empty), and
`engine`.

## The advisor

`advisor show [--json]` prints the configured advisor, whether it is still a candidate (and why not), and its quota.
`advisor set --backend B [--model M]` changes it, with a typed confirmation. It writes `[advisor] backend` and
`[advisor] model` and keeps every other key of the table — `weekly_report`, `permission_mode` and `workspace` — as the
file holds it, so choosing an advisor never resets how far the GUI's panel may go.

**The panel's permission mode, workspace and card expiry** ([ADR 0019](adr/0019-full-control-from-the-gui.md) §3.1-§3.2,
[ADR 0020](adr/0020-waiting-cards-and-report-publishing.md) §1-§4) are three more keys of `[advisor]`, and all three
are Critical settings the GUI writes through `config.set`:

- `permission_mode` is `read` (the default), `manual`, `auto` or `full`: how much the GUI's advisor panel may do on
  this computer. The modes offered are the ones the advisor's installed CLI lists for its own `--permission-mode` flag,
  so a mode the CLI does not know is not offered and a turn in one is refused. Claude offers all four as far as its CLI
  lists them (`manual` and `auto` both pass the CLI's default permission mode — `default`, or `manual` on a CLI that
  lists that name instead — and `full` is `bypassPermissions`); Codex offers `read` and `full` only (`full` is its
  `danger-full-access` sandbox); every other backend offers `read` alone. `ask` and `chat` always run in Read.
  `auto_edits` is gone (ADR 0020 §1): a file that still names it is read as `auto`, and the Settings screen says so
  once. In Manual and Auto the CLI runs in its own default permission mode with the program's permission tool, so the
  program's rule decides what asks: Manual makes every request a card, and Auto allows the ones that are not locked and
  raises a card for the locked actions (the program's own settings and data, anything outside the workspace folders,
  the computer's own settings and software, and git history that cannot be recovered). A file change is decided on its
  exact path; a command is decided on its text, so Auto is a convenience, not a lock.
- `workspace` is the list of folders the advisor may work in, in every mode but Read: absolute paths that exist, never
  the data directory, a folder inside it or a folder that contains it, the configuration directory (the same three
  ways), a filesystem root or the home folder itself. Symlinks are resolved first. It is empty by default, so an acting
  mode needs the owner to name its folders first; a turn in one with no usable folder is refused with a message naming
  the setting. The CLI runs in a fresh folder of its own inside the data directory
  (`<home>/advisor/turns/<turn_id>`, created when the turn starts and removed when it ends) and gets the listed folders
  as its only extra directories, with the owner's own settings only: no project or local settings, hooks, plugins or
  instruction files of a listed folder are loaded.
- `card_expiry` is `10m`, `1h`, `24h` or `never` (the default): how long a permission card waits for the owner before
  it closes `expired`. `never` means a card waits until the owner answers it, even across an Engine restart.

An unknown mode, a workspace that is not a list of absolute paths, and any other unknown `[advisor]` key refuse to
load with the reason (exit **2**), like the rest of the table. A folder that is deleted after it was listed does not
make the table unreadable: the turn that needs it is refused instead. A write that names `permission_mode` or
`workspace` and would leave an acting mode with no usable folder is refused before anything is written, with the
reason the owner can act on (ADR 0019 §3.2); a write that names neither keeps the file as it is, so a
configuration already in that state stays editable and the GUI's panel guides the fix.

`ask "<question>" [--json] [--timeout S]` runs one non-interactive turn and prints the answer. Without an advisor it
exits 3 and names `agimaestro setup`; a backend that needs a registration exits 3 and names
`agimaestro mcp register --client <kind>`. The turn is stored in `advisor_turns` (question, answer, backend, model,
tool calls, status, error, cost). `--json` prints `{"turn_id", "answer", "backend", "model", "status"}`.

`chat [--backend B] [--model M]` starts the advisor CLI in this terminal, with the program's MCP server and the
advisor instructions attached. The CLI's own interface is the chat; AGI Maestro does not build a second one, and the
transcript stays with the CLI. It needs an interactive terminal (stdin and stdout are TTYs): without one it exits 3 and
names `ask`. Without an advisor it exits 3 and names `agimaestro setup`; a backend that needs a registration exits 3
and names `agimaestro mcp register --client <kind>`. A backend that takes a per-launch MCP configuration gets an
`advisor-session` token that expires after 12 hours, revoked when the CLI exits. One row per session is stored in
`advisor_sessions` (`session_id`, `started_at`, `ended_at`, `backend`, `model`, `exit_code`, `cwd`), and the process
exit code is the CLI's. `--json` prints `{"session_id", "backend", "model", "exit_code", "started_at", "ended_at",
"cwd"}`.

## Model routing review and measurement

`models setup` reads the catalogue and the published index, refreshes eligibility, asks the advisor to review the
routing table (one turn, about 5,000 tokens; no probe, no gate call, and no web research session), and proposes the
routing table (using the fallback ranking when no advisor is set). The weekly `model_sync` job does the same and runs
the advisor review only when `model_review.due` reports changes.

`agimaestro models review [--show] [--json]` runs one review now whatever `due` says and prints per tier the order
with the advisor's reasons, the models left out, what was dropped, and what happened to the table. `--show` prints
the last review without calling the advisor.

`models sync --probe --measure`, `models probe` and `models measure` remain available when you want explicit
measurements. They spend model quota, so they say what they will spend before they start and what they are doing
while they run.

- **The estimate.** Before spending, the command prints to stderr how many probes and gate calls each backend will
  make and the expected minutes, and notes that it spends model quota. The minutes come from the median latency of
  this database's past probe and measurement runs per backend (60 s per call when there are none), divided by the
  number of backend lanes. Under `--json` the estimate is part of the one document, under `estimate`.
- **One backend at a time (`--backend`).** `models sync --probe --measure --backend
  vibe` measure one backend's models and leave the other backends' quota alone. The option is repeatable
  (`--backend vibe --backend ollama`) and takes a backend of `model_registry.KNOWN_BACKENDS` (`agy`, `vibe`, `codex`,
  `ollama`, `claude`); any other name is a usage error (exit **2**) before anything is spent. The filter reaches the
  probes (`model_probes.probe_candidates`/`probe_models`), the measurement plan
  (`model_benchmarks.measurement_plan`/`run_measurements`) and the pre-spend estimate
  (`model_lanes.estimate_for_run`), so only the chosen backends' models are selected, gated and counted; the other
  backends keep the measurements they already have. `agy models` (the catalogue sync) runs only when `agy` is in the
  filter or no filter is given, and research and evidence need no filter: both sessions cover every model line of the
  catalogue, so a filtered run skips them (`research`/`evidence` status `SKIPPED`, reason `BACKEND_FILTERED`) while
  the program's own read of the published index still runs, because it spends no model quota. The proposal and its
  automatic approval still cover the whole table. The run's document carries the filter under `backends`, the
  `model_measure` job carries it in its payload (and its `dedupe_key`, `models:measure:vibe`, so a filtered run never
  dedupes into an unfiltered one), and `models progress` prints it as `Backends: vibe`. `models setup --backend B`
  only decides whether `agy models` runs: setup tests no model, and its review and proposal cover the whole table.
- **One effort per model line.** A model line (`claude-opus-5-5`) is measured once before its other efforts
  (`-low`, `-medium`, `-high`). Probes run the line's representative first (`medium` when offered, else the first by
  `EFFORT_ORDER`); the other efforts are probed only after it passed. A line-level failure — `MODEL_SUBSTITUTED`, an
  attestation failure, `AUTH_REQUIRED`, a backend that is not logged in, `QUOTA_EXHAUSTED`, `POLICY_DENIED` — is
  inherited by them without a call: each gets a probe row with the same status, the error `LINE_FAILED <ref>: ...`
  and `metrics_json {"inherited_from": <ref>}`, so eligibility treats it like the representative and does not offer
  it again until the catalogue changes. A low score or a timeout is the effort's own result and is never inherited.
  The gate measures at most one effort per line per run; the others are deferred with `LINE_REPRESENTATIVE_FIRST`,
  or `LINE_FAILED` when the representative's two gate calls both failed at line level. An effort of the active
  routing table keeps its priority and is never deferred that way.
- **A probe that ended `ERROR` is retried.** `ERROR` is an infrastructure failure (a timeout, a CLI error, an
  attestation failure), not a verdict on the model, so a model whose newest probe is `ERROR` and older than 6 hours
  is treated as unprobed by the next automatic run. `PASSED`, `FAILED` and `ATTESTATION_FAILED` are verdicts and are
  never retried, and neither is a `MODEL_SUBSTITUTED`: the backend answered with another known model line, and it
  answers the same way every time (agy's routing aliases do), so a retry only spends the same quota again. An
  inherited line-level row follows the same rule. The probe cap and the per-line representative order still apply,
  and `--reprobe` still probes everything.
- **The ranking.** Each tier holds a ranked list of `ACTIVE` candidates, ordered by quality band, then the own
  quality (the gate accuracy when no published index is in the band, the published index when it is below it), then
  speed, then tokens per call, then latency, then the ref. A candidate whose measured median gate latency is more
  than 3× the fastest candidate of its tier is ranked behind the candidates that are not, whatever it costs, so a
  free local model that needs ten minutes per call is not the first choice of `CRITICAL` or `CATASTROPHIC`; a
  candidate without latency data is not penalized. The rationale of every tier names the latency it used. The
  proposal is built from the eligibility the run itself produced: after the probes and gate calls, and before the
  proposal, the sync recomputes the eligibility table from the latest discovery snapshot's own facts (no agent CLI
  runs again) and stores it as a new snapshot.
- **Backends at the same time.** Probes and gate calls run one queue per backend in parallel (one worker per
  backend, sequential inside a backend); research and evidence collection run beside them, on web-capable backends
  and their own quota. Propose still runs last. The results carry `parallel_lanes`, the number of backend queues
  that ran at the same time. The run's probe cap (`--probe-max`) is shared across the
  backends, so one backend's catalogue cannot fill it and leave the other backends unprobed; the estimate counts
  the same selection.
- **The program's own read of the published index runs on every sync.** The leaderboard read spends no model quota
  (one or a few page fetches), so a sync with the evidence step enabled always runs it, whatever `evidence_due` says
  and whatever the Gemini quota is: only the researcher session stays behind those guards. The numbers are stored as
  their own evidence report (`backend: "program"`), so `current_evidence` reads them like any other (the newest value
  of a score wins, `EVIDENCE_MAX_AGE_DAYS` still applies) and a program report never makes the researcher session due
  or not due. The sync document says what was read under `evidence.program` (`status`, `accepted`, `rejected`,
  `rejected_reasons`, `lines`, `issues`), and the `model_measure` and `model_sync` job documents carry the whole
  `evidence` entry.
- **A web session that cannot pick a researcher yet runs again after the refresh.** Research and evidence need a
  model that is `ACTIVE` in the latest eligibility snapshot, and a first install has none before the probes and the
  gate finish: both answer `NO_WEB_BACKEND` when they run beside the probes. The sync runs them again after the
  eligibility recompute and before the proposal, so the proposal reads the published results the first run could
  not collect. A session that already ran is never repeated (a mature install is not slowed down), and the quota
  guards (`MIN_GEMINI_QUOTA`, `evidence_due`) are the first run's: a session they deferred is not retried. The
  document says which happened — `research.ran_after_measurement` and `evidence.ran_after_measurement` are `true`
  for a session that ran after the measurement, `false` for one that ran beside the probes.
- **Progress.** Every probe and gate call prints one line to stderr when it starts and when it ends, for example
  `[agy 2/5] claude-opus-5-5-medium probe ...` then `[agy 2/5] claude-opus-5-5-medium probe MODEL_SUBSTITUTED (22s)`,
  and a skipped effort is one line: `[agy] claude-opus-5-5-high, -low skipped: LINE_FAILED`. The `n/total` is the
  candidate count of the run, so a line-level failure that inherits its other efforts ends the lane before `total`.

`models progress [--json]` shows whether the `model_measure` Engine job is running, its log path
(`logs/engine/job-<job_id>.log`) and its last progress lines. `models overview`, `status --json` and
`agimaestro_get_status` carry the same block under `models.setup` (`running`, `job_id`, `state`, `pid`,
`started_at`, `log_path`, `last_lines`, `not_before`, `reason`, `backends`). `backends` is the job's `--backend`
filter (a list, or `null` when the run measures every backend), and the text view prints it as a `Backends:` line.
One measurement runs at a time: the job and every
spending `models` command in the foreground hold `locks/models-measure.lock`, so a manual `models measure` while the
job is active answers `BUSY` with its job id (and with the lock path when a foreground run holds it). A job parked in
`NEEDS_ATTENTION` waits for the user and does not block a manual command. A `model_measure` run that leaves no
usable model for any backend (no model has a complete gate, so there is no routing table to build) ends
`NEEDS_ATTENTION` with the reason, for example `no model passed the measurement: every agy line failed with
MODEL_SUBSTITUTED`; the reason is the job's `error`, so `jobs show`, the GUI's job screen and the `job_failed` alert
carry it. A run that leaves at least one usable model stays `SUCCEEDED`.

### The pins: `[routing.pins]`

A pin is the owner's own decision about the routing table, written in `config.toml` (ADR 0011 §11). One key per
tier, the value an **ordered** list of model refs:

```toml
[routing.pins]
ENTRY = ["agy:gemini-4-hydrogen-medium"]
STANDARD = ["agy:gemini-4-hydrogen-high", "vibe:glm-5-3"]
CRITICAL = ["agy:gemini-4-neon-high", "claude:opus"]
CATASTROPHIC = ["agy:gemini-4-neon-high"]
```

- **Pins come first.** `build_v2_proposal` puts a tier's pinned refs first, in the order written, and fills the
  remaining places with the automatic ranking (the cap and the family rule apply to those places only). Pins are
  never evicted, so a tier with more pins than the cap keeps them all.
- **A pin that cannot be used now is skipped, not deleted.** A ref that is not in the latest discovery snapshot, is
  not `ACTIVE`, is denied by the policy, is excluded for a small pool or has no complete gate run is left out of this
  proposal, named in the tier's rationale with the reason, and reported by the `pinned_model_unavailable` alert. The
  pin stays in `config.toml`, so it is used again as soon as the model is usable.
- **A pin change proposes at once.** `models pin`/`unpin` write the table through the same writer as the other
  `config.toml` writes (`config_edit`), then build a new proposal immediately — and automatic approval activates it
  when it is on — so the table follows the pins without waiting for a sync.
- **Validation on load.** An unknown tier, a value that is not a list, a repeated ref and a ref that does not parse
  are configuration errors: `models pins`, the proposal and the alert say what to fix instead of ignoring the table.
- **ADR 0023's spillover still applies.** A `claude` candidate that is not pinned is still placed second in `ENTRY`
  and `STANDARD` (used only when the quota above it is out); a model the owner pins first is used first.

Three commands read and write it:

| Command | What it does |
|---|---|
| `models pins [--json]` | Show `[routing.pins]` and, per pin, whether it can be used now, the reason when it cannot, and the facts it will be ranked with (family, published index, latency, quota left, the tier's gate accuracy) |
| `models pin TIER=REF [--position N]` | Add a pin, or move one that is already pinned (`--position` is 1-based; without it a new pin goes last and an existing one keeps its place). Human-only: an interactive terminal and a typed confirmation |
| `models unpin TIER[=REF]` | Remove one pin of a tier, or the whole tier when no ref is named (and the table, when it becomes empty). Human-only, like `pin` |

Under `--json`, `models pins` prints `{"pins", "tiers", "unavailable", "path"}`; `pin` and `unpin` print the table
after the change plus the proposal the change produced (`proposal`), and `unpin` only proposes when a pin really
left the table (`status` is `UNPINNED` or `NOT_PINNED`).

## Agent CLI updates

The agent CLIs (`agy`, `vibe`, `codex`, `claude`, `ollama`) update themselves outside AGI Maestro. agy went from
1.5.30 to 1.6.1 between 2026-12-14 and 2026-12-21 and changed its conversation records; every agy model then failed
identity attestation, and nobody was told until the owner's manual test. The discovery snapshot already records each
backend's version (`discovery_backends.version`), but discovery runs only on the weekly `model_sync`, on
`agents --refresh` and on `setup`, and nothing compared versions
([ADR 0016](adr/0016-additions.md) §2, migration 50).

- **The check.** The Engine reads the version of every installed backend at its start and then at most every **six
  hours** (`cli_versions.VERSION_CHECK_SECONDS`), in a background thread with a guard, exactly as it re-reads the
  quota: the loop never waits for a CLI, two checks never overlap, and each backend has its own deadline
  (`VERSION_CHECK_TIMEOUT_SECONDS`). The reading is the one discovery uses (`--version`): no login check, no model
  call, no quota. The pass writes `CLI_VERSIONS_CHECKED` with the versions it read, or `CLI_VERSIONS_SKIPPED` when
  the latest snapshot names no installed backend, and a check that raises is `CLI_VERSIONS_CHECK_FAILED` and never
  stops the Engine.
- **What a change does.** A version that differs from the one last seen stores a new discovery snapshot from the
  latest one's own facts (`discovery.refresh_versions`: no CLI runs and no quota is spent), writes the Engine log
  event `CLI_UPDATED` with the backend and both versions, records the update in `cli_updates`, and enqueues the
  `model_check` job for that backend and version (`dedupe_key = "model_check:<backend>:<version>"`, so one update
  gives one check). The same version read twice changes nothing.
- **The check of the models, cheaply.** `model_check` asks the models of that backend that the ACTIVE routing table
  uses — every tier's assignments, distinct, at most four, the first-ranked ones first — one liveness question each
  (`model_liveness.run_liveness`): the prompt `Answer with the JSON {"ok": true}`, a JSON schema, no repository
  context, a short timeout, through the normal backend dispatch so the runtime attestation still runs. It deliberately
  does **not** use the probe suite: a probe sends the whole fixture repository and asks for findings, 10-30k tokens per
  model, and a liveness call is a few hundred tokens. A check writes no probe row, so the measurement gate and the
  routing proposal read exactly what they read before. It holds `locks/models-measure.lock` for its whole run, so it
  never overlaps a measurement, and `max_concurrent` is 1. Every model answered: the job is `SUCCEEDED` and the
  `cli_updated` alert says "checked: N models still work". A model that failed identity attestation
  (`MODEL_SUBSTITUTED` or an attestation failure), an answer that was not that JSON, or any other failure (an auth
  error, a timeout): `NEEDS_ATTENTION` with a reason that names the models and the new version, so `jobs show`, the
  GUI's job screen and the `job_failed` alert carry it; the `attestation_drift` alert covers the format-change case.
  Nothing to check — no ACTIVE table, no model of that backend in it, or every model postponed by the quota reserve —
  is `SUCCEEDED` with the document saying so: a skip is not a failure.
- **What it spent.** The document's `tokens` sums what every call reported (`input`, `output`, `thinking`, `total`),
  and each model row carries its own `total_tokens`, so `jobs show` and `models check --json` say what a check cost.
- **The budget.** A check spends one call per model, so the per-job budget and `[quota.reserve]` apply exactly as
  they do to a measurement: a pool below its reserve postpones its models, and they are named as skipped
  (`QUOTA_RESERVED`), never failed.
- **`models check [--backend B] [--max N] [--timeout S] [--json]`** runs the same check on demand, in the foreground
  like `models probe` (it takes no measurement lock, exactly as `models probe` does not). Without `--backend` it
  checks every backend the ACTIVE table uses. It prints the document (`status`, `backends`, `models`, `checked`,
  `passed`, `failed`, `skipped`, `tokens`, `detail`) and exits **1** when a model no longer works. It records what it
  found on the same `cli_updates` row the job writes, so the alert follows either way.
- **What the owner sees.** `agimaestro agents` (and `agents --json`, `GET /api/v1/agents` and the MCP tool
  `agimaestro_agents_overview`) shows each backend's `version`, when it was **last checked** (`last_checked_at`: the
  version check's own time, or the snapshot's when no check has read it yet) and, when the version changed in the
  last seven days, the version it was **updated from** (`updated_from`). The GUI's Models screen shows the same two
  columns in its discovery table. The `cli_updated` alert (severity `info`) says "agy was updated: 1.5.30 → 1.6.1;
  AGI Maestro is checking its models" with the time it was noticed, and once the check answered, "checked: N models
  still work"; it is news for seven days (`cli_versions.CLI_UPDATED_DAYS`), and a model that no longer works is the
  `attestation_drift` warning's job.

### The CLIs on this computer

A version is not the only thing that moves: a CLI is installed, another is uninstalled, an account is logged out and a
free plan becomes a paid one. The six-hourly pass used to read only the backends the latest snapshot called installed,
so a CLI installed after that snapshot was never asked and one uninstalled long ago still looked installed — and, once
a metadata-only refresh had stamped `taken_at` to now, the pipeline preflight never collected again either.

- **The check.** `cli_versions.check_backends` looks at the machine itself: one filesystem lookup per backend
  (`Backend.advisor_executable`, agy's own discovery included; no CLI runs, no quota is spent) and compares the set it
  finds with the snapshot's. When the sets differ — or when the facts in the snapshot are older than
  `[discovery] max_age_hours` — it runs the normal full collection (`discovery.take_snapshot`, free, with the
  discovery deadlines) in the check's own background thread.
- **Snapshot age is the collection time.** Every snapshot carries `taken_at` (when its row was written) and
  `collected_at` (when its facts were collected, inside `host_json`, so no migration): `is_stale` reads the second one,
  so `refresh_eligibility`, `refresh_versions` and `refresh_models` — a pin edit, a proposal, a review, a version bump,
  a model-list change — no longer make yesterday's facts look new.
- **What a change does.** The Engine log event `BACKENDS_CHANGED` with the backends that appeared and disappeared and
  the login state and plan that changed, a `maintenance_markers` row (which is what the `backends_changed` alert reads
  for seven days; no migration), and the review trigger the collected snapshot feeds: the new model is "model added"
  and the Engine enqueues `model_review` exactly as it does for any other new model.
- **A CLI that fails to answer once is not a removal.** Removed means its executable is gone: a discovery that failed
  is still an installed CLI, and a version or a model list nobody could read changes nothing.

### The model lists the same check reads

A version is not the only thing that moves outside AGI Maestro. The owner removed
`qwen4-35b-a3b-uncensored-iq3_s` from ollama and added `muse-glimmer-1.5-30b-uncensored:iq2-xxs-rl` on 2026-12-21, and
`agimaestro agents` still listed the old model as ACTIVE: the model lists refreshed only on the weekly `model_sync`, on
`agents --refresh` and on `setup`. The same six-hourly pass now reads each installed backend's list
(`model_watch.read_model_lists`, through the existing `Backend.list_models()`: ollama's `/api/tags`, vibe's
configuration, codex's and claude's local lists, agy's catalogue path — no model call, no quota), each in a worker
thread with a deadline, and compares it with the latest discovery snapshot's models for that backend.

- **No difference:** nothing happens; `cli_updates.models_checked_at` (migration 51) records when the list was read.
- **A difference:** a new snapshot from the latest one's own facts (`discovery.refresh_models`: the new lists, no CLI
  run, no quota; the vanished model keeps a `NOT_OFFERED` row), the Engine log event `MODELS_CHANGED` with the backend
  and the models it added and removed, and a `model_list_changes` row — which is what the `models_changed` alert reads.
- **A removed model the ACTIVE routing table names:** the normal proposal (`model_ops.propose_document`, which
  recomputes the eligibility table first), activated at once when automatic approval is on, so a removed model is
  never dispatched. When it is off the proposal waits, and the alert says so with the `approve` command.
- **Added models go to the advisor.** The same pass enqueues one `model_review` job (ADR 0024 §2), at most one a day,
  and the advisor places the new model in the table. `agimaestro models review` asks for it at once. A review
  that failed or was rejected stores its own row (`status`, the error and the reasons) and raises the
  `model_review_failed` warning, whose remedy is the `models.review` operation; the next attempt waits 1, 2, 4
  and then 7 days while the same reasons and the same advisor fail, and a new reason or another advisor
  resets it to one day.
- **A backend that answers no models is a failed listing, not a removal.** Reading `[]` as "every model was removed"
  would empty the routing table over one bad night; such a backend is named in the check's errors and compared no
  further.

## The advisor's report on a scheduled job

When an advisor is set, a finished scheduled audit enqueues an `advisor_report` job (`parent_job_id` names the audit
job), and the old weekly job (`weekly --foreground`) asks for the same report at its end. The advisor is asked for a
short report on what the run did: which project was audited, its run id, the finding counts, the failures and the
model changes. The summary is framed as untrusted data. The report is stored as the turn (`advisor_turns`) and as
`reports/scheduled/<stamp>-advisor-report.md` (or `reports/weekly/` for the old weekly job), and a
`WEEKLY_ADVISOR_REPORT` event carries the turn id. A failed or missing advisor never fails the job: it records
`WEEKLY_ADVISOR_REPORT_SKIPPED` with the reason. `[advisor] weekly_report = false` in `config.toml` turns the report
off; the default is on whenever an advisor is set. `status --json` and `agimaestro_get_status` report the latest one
under `weekly_advisor_report` (`path`, `turn_id`, `created_at`).
