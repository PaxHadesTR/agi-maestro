# ADR 0026: Ready for a person who starts from nothing

- **Status:** accepted, 2026-12-25. Amends [ADR 0012](0012-headless-fixes.md) §2 (the agy gate),
  [ADR 0013](0013-interfaces-and-advisor.md) §2 (the setup wizard and the client registration),
  [ADR 0018](0018-gui.md) (adding a project), [ADR 0023](0023-claude-code-worker-and-small-pools.md) §3 (how a pool is
  measured), [ADR 0024](0024-the-advisor-keeps-the-routing-table.md) §1-§2 (the facts and the first review) and
  [ADR 0025](0025-the-program-looks-after-itself.md) §5 (what can be updated).

## Why

The program had passed a whole-program audit, 7,600 tests and a release review. Then its owner installed it from
scratch, as a new user would, and within twenty minutes found what all of that had missed: a routing table that
trusted a nearly empty pool, a table that fell apart in the terminal, a yes/no question that did not say what yes
means, a cron line where a person expects "every Monday", a path field without a "Browse" button. Following those up
led to worse: two installations on one computer changed each other's database, and auditing a repository ran that
repository's own commands.

What they have in common: every part was right for somebody who had used the program for a while.

## Decision

### 1. An installation keeps to itself

`AGI_MAESTRO_HOME`, `AGI_MAESTRO_DB`, `AGI_MAESTRO_CONFIG` and the program's entry in `PYTHONPATH` say where *this*
installation lives. The entry point takes them out of the process environment (`paths.adopt_environment`), and only the
program's own children get them back (`paths.child_environment`). An agent CLI, a project's tests, `git` and `docker`
start with a clean environment. An MCP client entry names all of these places, also the default ones, because what an
entry leaves out is inherited from whatever starts it.

The program starts itself as `python -P -m agi_maestro`. Without `-P`, Python looks for every module in the current
folder first, so a project with a `secrets.py` in its root broke the program. The Engine works from its data
directory, never from the folder its start was typed in.

A computer has one login entry. `osplatform.autostart_status` reads which data directory it starts, so a second
installation says that the entry is not its own instead of showing it as installed, and `engine uninstall` leaves the
entry of the other one, and the shortcuts made with it, as they are.

### 2. An audited repository runs nothing

A repository can carry configuration for the agent CLIs: hooks, MCP servers, plugins. All of them are commands on the
user's machine. The CLIs ask before they trust a folder in their own interface, but not in the one-shot mode this
program uses. So:

| CLI | What a repository could start | What stops it |
|---|---|---|
| `claude` | hooks in `.claude/settings.json` | `--setting-sources user` on every run |
| `vibe` | MCP servers in `.vibe/config.toml` | no `--trust`: Vibe ignores the folder's configuration |
| `agy`, reading | hooks and MCP servers in `.agents/`, `.agent/`, `_agents/` or `_agent/` | a repository that has such a folder is read from outside: the run starts in an empty folder and gets the path |
| `agy`, writing | the same | the folder waits beside the worktree during the run |
| `codex` | nothing | it ignores the configuration of a folder the user did not trust |

The four folder names are the ones agy's own documentation lists; the first version of this rule knew two of them. A
question asked with `agimaestro ask` inside a repository follows the same rule: Claude gets the flag, and agy starts in
an empty folder when the repository has such a folder.

The agy gate runs isolated, by its file (`python -I .../agy_gate.py`). As `python -m`, it imported modules from the
workspace first, and a repository with its own `json.py` answered in the gate's place. agy also lets a tool call through
when its hook cannot run (since 1.5.25), so after every write run the calls agy reports are compared with the ones the
gate allowed. A call the gate never judged fails the run.

### 3. The first routing table is built from true facts

Everything below is read for free, before the advisor is asked:

- **The tightest window limits a pool.** A pool with 100% of its five hours and 10% of its week is nearly empty.
- **What a pool holds** comes from the CLI's own records on this computer (`pool_history`): the tokens of every call in
  the current window, divided by the share of the window that is gone. A conversation that began before the window is
  left out, because its calls carry no time of their own and last week's tokens would make a pool look larger than it
  is. agy's "Claude and GPT models" pool turned out to hold a fifteenth of its Gemini pool, and rule 6 of ADR 0023 now
  excludes it on the first day.
- **A pool nobody could judge yet, that only sells other makers' models through a CLI,** ranks behind every other
  pool: it was never measured, or the CLI's own pool was not, so there is nothing to compare it with. The six-hourly
  check measures again, and rebuilds the table without a model call when the answer changed. The advisor is asked again
  too (at most once a day, as for every change): a ranking that leaned on such a pool may have left out the better way
  to the same model.
- **Which model an alias is.** Claude Code names the model in its first line, before it sends a request; the run is
  stopped right there. `claude:opus` is ranked as the exact model it is, from the first table on.
- **How much of the Claude quota is left** is in the stream of every Claude run.
- **Login and plan** come from `claude auth status`, from Vibe's own cache, and from the plan agy's own protocol server
  (`agy acp`) names when a session opens. That session is empty, sends no prompt, and keeps its files in a folder of
  its own that is deleted afterwards. Vibe's complete model list comes from its catalogue.

The advisor gets the pools as facts of their own (what a week holds, what is left and in which window) and the rule
that size counts, not today's percentage. The first build and the Engine's first check no longer ask for a review
each.

### 4. Setup asks what it must, and says what an answer does

`agimaestro setup` asks for the advisor and its model, for the client registration where a CLI needs one, and whether
the Engine starts at login. Every question says what each answer does and which one is recommended. It chooses no
project: the one the user wants may not be in any list, and the GUI is the better place for it. The recommended advisor
is one that can do the work: no free plan, enough quota, no change to another program's settings.

### 5. Adding a project is picking a folder

"Browse" opens the operating system's own folder window (`folder_picker`), and a picker inside the page where there is
none. The program looks at the folder and fills in the rest. The audit schedule is a choice in words ("every Monday,
04:00") everywhere; the cron line is a detail for those who want it. The schedule exists from the moment of the
registration, and the first card of a project's settings is where it is changed or turned off. The switch is the
owner's: registering the project again (a new name, a moved folder, "Enable project") never turns it back on.

### 6. A copy installed from a clone can be updated

`pip install .` in a clone leaves a record that names the folder. When the folder is a Git checkout with an origin, that
is a source like any other ([Updates](../updates.md)). After a `git pull` in that folder the installed copy is no
commit that could be put back, so the program starts no update and names the one command that settles it.

### 7. The page opens in the reader's language

The browser's language when there is a catalog for it, else English; the language switch comes before both. The tray
icon and the notifications already followed the system's language this way.

### 8. The Engine brings its icon

On Windows the notification-area icon of [ADR 0022](0022-tray-icon.md) existed, but only the last question of
`engine install` offered it. `setup` never mentioned it, so a first-time user had no button to open the GUI or to stop
the Engine.

- **The Engine starts the icon** when it starts: after `setup`, `gui`, `engine start`, at login and after an update.
  The icon stays when the Engine stops, because starting it again is what the icon is for.
- **"Quit tray" closes it** until the Engine starts the next time, or until `agimaestro tray` shows it again.
- **`[tray] enabled = false`** (Settings, "Icon next to the clock") turns it off. The running Engine follows a change
  within seconds.
- **One mechanism.** The Startup-folder shortcut and its question are gone: the Engine's login entry brings the icon.
  `engine uninstall` still removes a shortcut an older version made.
- **The icon runs the code that is installed.** It records the build it started with, and an Engine of another build
  replaces it. An icon whose data directory is gone closes.
- **A click opens the GUI,** and starts the Engine first when it is stopped. A right-click shows the menu.

## Consequences

- A project's own agent configuration (its skills and rules included) does not reach an audit or a fix. What the agents
  need to know about a project belongs in the files they read.
- `docs/adr/0012` §2 said the project's hook groups are kept beside the gate's. They are not any more.
- Records of work done on another computer are missing, so a pool can be measured smaller than it is.
  `[policy] min_relative_capacity = 0` turns the rule off, and a pin (ADR 0011 §11) keeps a model whatever is measured.
