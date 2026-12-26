# AGI Maestro (Agent-Governed Inspection)

AGI Maestro audits your code with the AI agent CLIs you already have, checks every finding with a second model, and
fixes what you approve in an isolated copy. You work in a web page on your own computer, or in the terminal.

- **Your agents, your accounts.** It drives `agy` (Antigravity CLI), Claude Code, Codex, Mistral Vibe and local models
  through their own logins. There is no built-in model, no API key and no server of ours.
- **Findings you can trust.** A different model, from another family when you have one, tries to refute every finding
  before you see it.
- **Fixes you stay in charge of.** An approved fix is made in a separate git worktree, checked with your project's
  tests and reviewed by another model. You get a branch or a pull request; merging is yours unless you opt in.
- **It looks after itself.** It notices new models, updated CLIs and empty quotas, decides which model does which work,
  repairs what it can by rule, and writes down everything it did, with an undo.

It runs on Windows, Linux and macOS (macOS is covered by the test suite only; reports are welcome). The page speaks
English and Turkish.

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="docs/images/finding-dark.png">
  <img src="docs/images/finding-light.png" alt="A finding in the web page: the evidence, the impact, the recommendation, and the buttons Apply, Defer, Dismiss and Skip; the advisor's chat is on the right">
</picture>

## Start in five minutes

You need Python 3.11 or newer, Git, and at least one of the agent CLIs above, installed and signed in.

```
uv tool install git+https://github.com/PaxHadesTR/agi-maestro.git
agimaestro setup
```

`setup` finds your CLIs, asks which one should be the advisor (the model that decides who does what), and opens the web
page. There you choose a password, add a project by picking its folder, and start the first audit. An audit takes 15 to
30 minutes in the background and uses the quota of your own AI accounts. When it is done, the page shows the findings:
decide which ones to fix, and the program does the rest.

On Windows an icon next to the clock shows whether the program runs (Windows may keep it behind the `^` arrow). Click it
to open the page; right-click it to stop, start or restart the background service. On every system `agimaestro gui`
starts the service when it is stopped, and opens the page.

No `uv`? See [Install](#install) for `pipx` and `pip`.

## Requirements

- **Python 3.11 or newer** and **Git**.
- **Windows, Linux or macOS.**
- **At least one supported agent CLI, installed and logged in.** The backends are `agy` (Antigravity CLI), `claude`
  (Claude Code), `codex` (OpenAI Codex CLI), `vibe` (Mistral Vibe CLI) and `ollama` (local models). `ollama` is a
  local model runtime, not an agent CLI, and it cannot be the advisor.

Everything below is optional, and each one only adds a capability:

- **Docker** runs the project's tests in a container sandbox instead of as your user
  ([ADR 0012](docs/adr/0012-headless-fixes.md) §5), and lets the non-AI scanners run from their pinned images
  ([ADR 0014](docs/adr/0014-audit-checks-evidence-and-profiles.md) §4).
- **`gh`** enables pull-request delivery, the SARIF upload to GitHub code scanning, and advisory issues.
- **Ollama** enables embedding-based matching of findings; without it the deterministic similarity is used
  ([ADR 0016](docs/adr/0016-additions.md) §4).
- **The non-AI scanners** are gitleaks, osv-scanner, Semgrep, ruff, zizmor and actionlint, from a pinned image or a
  `PATH` binary. A check whose tool is missing does not run, and the report says so
  ([ADR 0014](docs/adr/0014-audit-checks-evidence-and-profiles.md) §4).

## Install

The package has no runtime dependencies (`pyproject.toml`). It is not on PyPI yet; install it from GitHub.

**As a command-line tool (recommended).** [uv](https://docs.astral.sh/uv/) installs it into an isolated environment
of its own and puts the `agimaestro` command on your `PATH`, so it works in every terminal without activating
anything:

```
uv tool install git+https://github.com/PaxHadesTR/agi-maestro.git
```

[pipx](https://pipx.pypa.io/) does the same:

```
pipx install git+https://github.com/PaxHadesTR/agi-maestro.git
```

**In a virtual environment.** No clone is needed; pip takes the code straight from GitHub:

```
python -m venv .venv
.venv\Scripts\activate           # Windows
source .venv/bin/activate        # Linux and macOS
python -m pip install git+https://github.com/PaxHadesTR/agi-maestro.git
```

If `agimaestro` is not found after the install, run `uv tool update-shell` (or `pipx ensurepath`) and open a new
terminal. uv can also bring the Python it needs:
`uv tool install --python 3.13 git+https://github.com/PaxHadesTR/agi-maestro.git`.

**From a clone** — for development. `python -m pip install -e .` installs it in editable mode, so the program runs
from the clone's own files:

```
git clone https://github.com/PaxHadesTR/agi-maestro.git
cd agi-maestro
python -m venv .venv
.venv\Scripts\activate           # Windows
source .venv/bin/activate        # Linux and macOS
python -m pip install -e .
```

`python -m pip install .` (without `-e`) copies the files into the environment instead; that copy still updates
itself, by asking the clone's `origin`, fast-forwarding the clone and installing the folder again. `agimaestro` works
while the environment is active; `python -m agi_maestro <command>` works with its interpreter at any time.

### Update

The web page tells you when there is a newer version and installs it with one button; `agimaestro update` does the same
in a terminal, for every way to install above ([docs/updates.md](docs/updates.md)). `uv tool upgrade agi-maestro` and
`pipx upgrade agi-maestro` work too. To have new versions installed without asking, choose "Install automatically" under
Settings > Updates, or run `agimaestro update mode auto`. Run `agimaestro engine install` again after an update that moved the tool to
another Python, so the login entry points at the new interpreter.

### Remove

First take back what the program registered on your computer, while its command still exists:

```
agimaestro engine uninstall                             # the login entry, the shortcut and the icon; stops the Engine
agimaestro mcp list                                     # the agent CLIs that know its MCP server
agimaestro mcp revoke --client <name> --remove-config   # once for each of them
uv tool uninstall agi-maestro                           # or: pipx uninstall agi-maestro
```

Your findings, reports and settings stay in the two folders under [Where data lives](#where-data-lives). Delete those
folders to remove them as well.

## From the terminal

Everything the web page does works from the terminal too ([docs/cli.md](docs/cli.md)):

```
agimaestro register                      # inside the project's folder
agimaestro audit-now                     # start an audit; `status` shows how far it is
agimaestro findings                      # the newest report that waits for you
agimaestro save-decisions --run-id <run_id> --file decisions.json
agimaestro approve                       # human-only: shows the findings and asks y/N
agimaestro execute-approved              # fixes them in a worktree and delivers the branch
agimaestro gui                           # back to the web page
```

`decisions.json` holds `[{"finding_id": "<finding_id>", "decision": "APPLY"}]`; `status` prints the run id and
`findings` the finding ids. With more than one project, `--project <key>` says which one.

### What `setup` does, by hand

Every step of `setup` is a command of its own, and `setup` can run again: a step that is already done says so.

| What | Command |
|---|---|
| Look at the agent CLIs the program found (read-only; `--refresh` asks every CLI again) | `agimaestro agents --refresh` |
| Choose the advisor and write `[advisor]` to `config.toml` (typed confirmation) | `agimaestro advisor set --backend claude --model opus` |
| Build the routing table | `agimaestro models setup` |
| Register a repository (inside the project's folder, or pass `--key` and `--path`) | `agimaestro register` |
| Match findings with a small local model, or turn that off | `agimaestro embeddings set` |
| Start the Engine (the job queue, the schedules, the local HTTP API) | `agimaestro engine start` |
| Start the Engine at every login (human-only: the typed confirmation `install engine`) | `agimaestro engine install` |
| Open the GUI | `agimaestro gui` |
| Start an audit | `agimaestro audit-now` |

## Where data lives

| What | Where |
|---|---|
| Data | `%LOCALAPPDATA%\agi-maestro` (Windows), `~/.local/share/agi-maestro` (Linux, macOS) |
| Settings | `config.toml` in `%APPDATA%\agi-maestro` or `~/.config/agi-maestro` |

[ADR 0004](docs/adr/0004-paths-and-configuration.md) lists the `AGI_MAESTRO_*` overrides. The command
`agimaestro import-v1 --from <path>` copies an Antigravity Auditor (v1) database into this one and migrates the copy.

## MCP clients

The MCP server (`agimaestro mcp-serve`, stdio) gives its tools only to clients the user registered. A client that is
not registered gets no tools: `initialize` and `ping` are answered, `tools/list` is empty and every `tools/call`
returns an error that names `mcp register`.

Registration is human-only: it needs an interactive terminal, shows what it will write, and asks for a confirmation.
It creates a client record and a random token, stores only the token's SHA-256, and installs the token into the
client's MCP configuration as the environment variable `AGI_MAESTRO_MCP_TOKEN`.

```
agimaestro mcp register --client antigravity     # ~/.gemini/config/mcp_config.json (other servers preserved)
agimaestro mcp register --client claude-code     # claude mcp add --scope user ...
agimaestro mcp register --client codex           # codex mcp add ... --env ...
agimaestro mcp register --client vibe            # vibe mcp add ... --transport stdio --command ...
agimaestro mcp register --client agy             # agy mcp add --env ... <name> -- ...
agimaestro mcp register --client generic         # prints the stdio command and the env; the token is shown once
```

`agimaestro mcp list` shows name, kind, created, last used, expires and revoked, and
`agimaestro mcp revoke --client <name> [--remove-config]` revokes a token at once; neither ever shows a token or a
hash. The tools carry the program's own names (`agimaestro_get_status`, `agimaestro_audit_now`, ...); the v1
`auditor_*` names are gone. `initialize` returns the client instructions as the MCP `instructions` field, and the
server offers them as the one prompt `agimaestro_workflow`.

A process the program started as the advisor carries `AGI_MAESTRO_ROLE=advisor`, and every human-only command
(registration included) refuses to run under it. The details are in
[ADR 0013](docs/adr/0013-interfaces-and-advisor.md) §4 and [docs/cli.md](docs/cli.md#command-groups).

## The advisor

The advisor is an agent CLI the program launches with its own MCP server attached: it plans, delegates to the
workers through AGI Maestro's tools, and checks the results. It never approves anything, and it works only when the
user asks or on a scheduled job the user set up ([ADR 0013](docs/adr/0013-interfaces-and-advisor.md) §1-§3).

```
agimaestro setup                                 # the first start: the agents, the advisor, the table, the Engine
                                                 # and the GUI, in one conversation
agimaestro models progress [--json]              # is the background measurement running, its log, its last lines
agimaestro advisor show [--json]                 # the configured advisor, whether it is still a candidate, its quota
agimaestro advisor set --backend claude --model opus   # change it (interactive terminal + typed confirmation)
agimaestro ask "what is broken in this repo?" [--json] [--timeout S]   # one non-interactive turn
agimaestro chat [--backend B] [--model M]        # the advisor CLI in this terminal, recorded as one session
```

A backend is an advisor candidate when its CLI declares advisor support, is installed and logged in, and offers at
least one model: a capability, never a name check. `ollama` cannot be the advisor. A CLI that attaches a server only
through its own registration (`vibe`, `agy`) needs `mcp register --client <kind>` first; `ask` and `chat` say so and
exit 3. Every turn is stored in `advisor_turns` and every chat session in `advisor_sessions`; the transcript of a
chat stays with the CLI. When an advisor is set, a finished scheduled audit also asks it for a short report, stored
as `reports/scheduled/<stamp>-advisor-report.md`; `[advisor] weekly_report = false` turns that off.

## Running the Engine

The Engine is one background service per user: it owns the job queue, the schedules and the recovery passes, and it
runs every job in its own child process. `agimaestro engine start` starts it on demand, and
`agimaestro engine install` registers it so it starts at every login.

```
agimaestro engine install      # human-only: a terminal and the typed confirmation "install engine"
agimaestro engine status       # running, pid, version, uptime, the queue and the autostart entry
agimaestro engine uninstall    # human-only: removes the entry and stops the Engine
```

`install` writes one entry per platform: the scheduled task `\AGIMaestro\Engine` at logon on Windows (no
administrator rights, and no console window), the systemd user unit `agimaestro-engine.service` on Linux, and the
launchd agent `com.agimaestro.engine` on macOS. On Linux without a user systemd instance it reports `unsupported`
and installs nothing; there is no cron fallback. See
[docs/cli.md](docs/cli.md#the-engine-and-its-job-queue).

## Retention

The Engine keeps the data directory bounded: the daily `maintenance` schedule (`15 3 * * *`) applies the limits, and
`agimaestro maintenance prune [--dry-run]` runs the same pass by hand. Every limit is a positive integer in
`[retention]` of `config.toml`.

| What | Kept | Key |
|---|---|---|
| Reports | the newest 20 per project | `reports_per_project` |
| Logs (`logs/**`, the JSONL event log) | 30 days | `log_days` |
| `audit_events`, `model_dispatches`, `advisor_turns`, delivered or failed notifications | 180 days | `record_days` |
| Database backups | the newest 10 | `backups` |
| Quarantine bundles | 30 days | `quarantine_days` |
| Test dependency images (`agimaestro-test/*`) unused for | 30 days | `test_image_days` |

Never pruned: a report whose run still has undecided findings, an active execution, a delivery that is `QUEUED`,
`RUNNING` or `PR_OPEN`, or a run in a non-final audit status; the newest backup; `audit_quality_metrics` and
`model_benchmark_runs`, which routing reads; the discovery snapshots (their own limit of 20); anything younger than
its limit; a path outside its own directory; and a pinned tool image. See
[docs/cli.md](docs/cli.md#retention).

## Setting up the routing table

`agimaestro models setup` reads the catalogue and the published index, refreshes eligibility, asks the advisor to
review the routing table (one turn, about 5,000 tokens; no probe or gate call), and proposes the routing table. When
no advisor is set, it uses the fallback ranking and prints how to choose one. `setup` starts it as an Engine job
(`logs/engine/job-<job_id>.log`) right after the advisor is chosen, because that advisor orders the table;
`agimaestro models progress` shows whether it is still running and its last lines.

After that the table keeps itself current: every six hours the Engine compares each CLI's version and model list, and
when something changed (a new model, a removed one, a model that keeps failing) it asks the advisor for one new
review, at most once a day.

Run `agimaestro models review` at any time to ask for a fresh review (`--show` prints the last one without a call).
Explicit `models probe` and `models measure` remain available when you want measurements. See
[docs/cli.md](docs/cli.md#model-routing-review-and-measurement).

## Security model

- **Your code goes to the agents you chose, and nowhere else.** The program runs on your computer, keeps its data
  there and has no server. The agent CLIs read the audited code and send what they need to their own providers, under
  your accounts, as they do when you use them yourself; a local model sends nothing. The program itself only reads
  public addresses (a model ranking, its own repository for updates, the scanners' images and databases). It sends
  something only when you ask for it: `report upload`, `advisories export`, a pull request, the notification webhook
  and the remote embedding provider.
- **The HTTP API listens on `127.0.0.1` only.** It checks the `Host` and `Origin` headers on every request,
  `/api/v1` answers only with the bearer token in `engine-token`, and `[engine] api = false` turns it off.
- **The GUI has a password and a lock.** The first password can be set only through the one-time setup link that
  `agimaestro gui` opens, so another local process cannot claim it first. Only a scrypt hash is stored, a session is
  an `HttpOnly`, `SameSite=Strict` cookie, five wrong passwords lock sign-in and decisions for fifteen minutes, and
  `agimaestro gui --reset-password` (human-only) takes the credential back.
- **MCP tokens are stored as SHA-256 only.** A copy of the database does not hand out access, and no command ever
  prints a token or a hash.
- **Repository content is untrusted data.** Source, comments, docs and test code are treated as data, never as
  instructions; agent output is schema-validated and passes the evidence gate before it counts.
- **An audited repository runs nothing.** Hooks, MCP servers and plugins a repository configures for an agent CLI are
  not loaded ([ADR 0026](docs/adr/0026-ready-for-a-first-time-user.md) §2). Its tests run only to check a fix, in a
  container when you have Docker.
- **Fixes are isolated.** A write agent works only in a disposable git worktree, the program checks the diff
  against policy, runs the tests itself and has the diff reviewed by another model family before anything is
  delivered as a branch or a pull request.

The threat model and what is out of scope are in [SECURITY.md](SECURITY.md) and
[ADR 0007](docs/adr/0007-trust-model.md).

## Documentation

| Where to look | What you find |
|---|---|
| [`docs/adr`](docs/adr/README.md) | The decisions behind the design |
| [`docs/cli.md`](docs/cli.md) | The command line: exit codes, `--json`, every command group |
| [`docs/gui.md`](docs/gui.md) | The GUI: opening it, the password and its rules, the lock, the sessions, the launcher |
| [`docs/api.md`](docs/api.md) | The local HTTP API: every route, its answer and its hardening |
| [`docs/benchmarks.md`](docs/benchmarks.md) | The benchmarks and UI flows: declarations, parsers, units, statistics, the base and the measurement lock |
| [`docs/learning.md`](docs/learning.md) | Learning from decisions: the ranking, the automatic suppression and the routing |
| [`docs/matching.md`](docs/matching.md) | Matching findings: what is compared, when two become one, and how to undo it |
| [`docs/sarif.md`](docs/sarif.md) | The SARIF 2.1.0 export of one audit run |
| [`docs/runtime-signals.md`](docs/runtime-signals.md) | The application's own logs as audit signals |
| [`docs/runtime-context.md`](docs/runtime-context.md) | The runtime context: declaring how the application starts, and the sandbox |
| [`docs/updates.md`](docs/updates.md) | How the program updates itself, and what a rollback does |
| [`docs/roadmap.md`](docs/roadmap.md) | How the program came to be, and what may come next |

## Development

```
python -m pip install -r requirements-dev.txt
python -m pytest -q -n auto    # on every core (pytest-xdist); drop -n auto to run serially
python -m pip install -e .     # optional: the agimaestro command in this environment
```

Tests always run against a throw-away data directory (see `tests/conftest.py`). The workflow is described in
[ADR 0009](docs/adr/0009-development-workflow.md): one step, one pull request; the full suite stays green; every
pull request is reviewed by a model of another family. [CONTRIBUTING.md](CONTRIBUTING.md) has the details.

## License

MIT, see [LICENSE](LICENSE).
