# ADR 0025: The program looks after itself

- **Status:** accepted, 2026-12-23. Extends [ADR 0024](0024-the-advisor-keeps-the-routing-table.md) from the routing
  table to the rest of the program. Keeps the owner-only steps of [ADR 0007](0007-trust-model.md) and
  [ADR 0013](0013-interfaces-and-advisor.md).

## Why

Since ADR 0024 the routing table keeps itself right. The rest of the program still waits for a person: it notices a
problem, shows an alert, and names a command. An inventory on 2026-12-23 found, among others:

- A weekly audit that failed because the verifier did not answer was not tried again until the next week.
- A repository that was moved stops being audited until somebody registers it again, although its root commit proves
  which one it is.
- A time limit that is too short for a large repository fails the same way every week.
- Nothing tells the owner that a new version of the program exists, and nothing installs it.
- An agent CLI installed after the setup was unknown until the weekly scan.

The owner's requirement: nothing that the program can find out and put right by itself may need a setting by hand.

## Decision

The same division of work as in ADR 0024. **The program collects facts and repairs what a rule can repair. The advisor
judges the rest, from a closed list. The program checks, applies, measures and undoes. The owner sees everything and
can undo it.**

### 1. Repairs by rule (no model call)

The Engine runs an `upkeep` pass at its start and every hour. It is a closed registry: every repair has a code, a
detection that only reads, an action, and limits (how often per subject, how long to wait).

The program repairs a condition **without asking** only when all of these hold:

- it can be undone, or it only repeats something the owner already decided (an audit on the schedule, a delivery that
  was approved, a login entry that was installed);
- it changes no code of the user and approves nothing;
- it brings no new software to the computer;
- it weakens no protection (a limit on money, a sandbox, a permission, a password).

| Code | Condition | What the program does | Limit |
|---|---|---|---|
| `audit_retry` | the newest audit of a project failed for a reason that is not the user's | continues at the verification when the primary audit is complete, else audits again | once per failed job |
| `delivery_retry` | an approved delivery or report publication failed in the last three days, and the cause can pass (network, `gh` login) | tries again when `gh` answers | 3 times, a day apart |
| `repo_moved` | a registered folder is gone, and exactly one known folder has the same root commit | registers the new path | once per move |
| `autostart_stale` | the installed login entry starts an interpreter that is gone, another copy of the program, or a data directory that holds no installation any more (never the entry of a second installation) | writes the entry again | once a day |
| `holder_missing` | a pinned image is present, but nothing protects it from `docker prune` | creates the holder container | once a day |
| `disk_low` | less than 2 GB is free on the data disk | runs the retention pass now, with the owner's limits | once a day |
| `database_compact` | more than a quarter of a database over 50 MB is free space | compacts it while no job runs | once a week |
| `time_limit` | at least 2 of the last 5 runs of one kind of work ended at the time limit | raises that limit by half, up to three times the default; lowers it again when the work is fast | once per 3 runs |

Everything else stays a question to the owner: an alert whose button does the work. That covers a missing tool image
(a download), a new repository found next to the registered ones, an ambiguous move, and an update of the program.

### 2. Settings the program tunes

`learned-settings.json` in the data directory holds the values the program chose. `paths.load_config` lays them
**under** `config.toml`: a value the owner wrote always wins, and the program never edits `config.toml`. Settings
shows such a value with the source "learned", its reason, and a button that returns to the default.

Only the keys of one closed list can be learned, each inside fixed bounds: the time limits of the audit passes, the
verification and the fixes, `engine.max_jobs`, `engine.max_quota_parks`, `repair.max_attempts`,
`benchmark.lock_wait_seconds`, and the hour of a schedule the owner did not change. Money limits, quota reserves,
retention, permissions, delivery and approval modes, the sandbox and the advisor are never on the list.

### 3. The advisor's upkeep review

At most once a week, and only when facts remain that no rule solved, the advisor gets one turn. It has no tools, sees
no repository content, and gets a compact document: results and durations per kind of work, repeated failures with
scrubbed reasons, the tunable keys with their bounds, and what earlier changes did. It answers with at most three
changes, each with a reason, and notes for the owner. The program checks every change against the list and the bounds
and drops the others with a reason. The review shares the `advisor_report` budget: a budget that refuses it is
written into the review's journal row and into the upkeep job's document, and the review is asked again next week.
The pass itself succeeds either way, because a job that waited for the owner would hold its dedupe key and keep
every later pass — and every repair by rule — from running.

### 4. Every change is measured

A tuned value is stored with the success rate and the median duration of the affected work before the change. After
five more runs, or 14 days, the program compares. When the success rate fell by 20 points or more, or the work became
half as slow again without more success, the old value returns, and the next review learns that the change did not
help. This is how the program improves itself without a person judging each step.

### 5. Updates of the program

The program knows where it was installed from: the metadata pip, uv and pipx write (PEP 610 `direct_url.json`), or the
Git checkout it runs from. Once a day it asks that same origin, and no other, for the newest release tag; without
release tags, for the newest commit of the installed branch. No address is built into the code.

`[update] mode` decides what follows:

- `notify` (default): an alert with a button. Installing new code from the internet is the owner's decision.
- `auto`: the program installs it by itself, when no job runs.
- `off`: no check.

An installation, by button or by itself, is done by a small helper that runs outside the environment it replaces:
verified database backup, stop the Engine, install with the tool that installed it, start the Engine, wait for its
answer. When the new Engine does not answer, the helper installs the previous commit again, restores the backup if the
schema had changed, starts the Engine, and the owner gets an alert. The same version is not tried again. A checkout with
local changes, or on another branch than its remote's default, is never touched.

The Engine also compares the installed commit, not only the version number, so code that was updated by hand is
running after the next pass instead of after the next restart.

### 6. The journal

`upkeep_actions` records every repair, change, update and return: when, what, why, by rule or by the advisor, the
value before and after, the result. The GUI's Upkeep screen and `agimaestro upkeep` show it, and undo what can be
undone. An undone action is not repeated for the same subject. `[upkeep] enabled = false` turns sections 1 to 4 off;
the alerts stay.

### 7. What this does not do

The program does not rewrite its own code. It improves its settings, its table and its repairs from its results; new
code comes only from the origin it was installed from. A defect in its own code is found and fixed as in every other
project: the repository is registered and audited, and the owner approves the fix.

## Consequences

- After the setup, a healthy installation needs the owner for findings and approvals, and for little else.
- A wrong repair is bounded by its limits and visible in the journal; a wrong setting is measured and withdrawn.
- One more advisor turn a week, only when there is something to judge.
- `load_config` has a second source. Every reader gets it without a change, and the owner's file keeps priority.
