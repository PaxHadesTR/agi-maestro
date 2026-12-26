# ADR 0020: Permission cards that wait for the owner, and publishing reports to the repository

- **Status:** accepted (2026-12-16, by the owner)
- **Date:** 2026-12-16
- **Amends:** [ADR 0019](0019-full-control-from-the-gui.md) §3.1 (the modes) and §3.3 (permission cards).

## Context

ADR 0019 gave the GUI's advisor permission modes with permission cards. Its gate
found a limit the owner rejected:

- The Claude CLI stops completely while a card waits, and the wait counts against the turn's 10 minutes. A card
  answered late leaves the advisor no time to work.
- An unanswered card is denied after 10 minutes, so work the owner wanted is lost when they are away from the desk.

The owner decided (2026-12-16):

- The program exists to automate work. When the owner has put the advisor in an automatic mode, it asks only for
  changes to settings and other locked actions, nothing else.
- In Manual mode it asks for every action, but a card must not stop the advisor's work. The 10 minutes only keep an
  unanswered locked change from happening.
- The owner must be able to keep an action waiting until they answer it, even for hours.

The owner also asked for an option to publish each audit's report into the audited repository as ordinary files (for
example `reports/agi-maestro/`). The option is off by default, because a report can carry sensitive information.

## Decision

### 1. The modes

| Mode | The advisor may | A card for |
|---|---|---|
| **Read** (default) | what ADR 0019 §3.1 gives Read | nothing (it cannot act) |
| **Manual** | run commands and edit files in the workspace | every command and every file change |
| **Auto** | everything in the workspace | the locked actions of §2 only |
| **Full** | everything | nothing |

- **Auto edits is removed.** A configuration that names it is read as **Auto**, and the Settings screen says so once.
- **The program's own rule decides what Auto asks for**, not the CLI's automatic mode. In Manual and Auto the CLI
  runs in its default permission mode with the program's permission tool. The CLI calls the tool for every action it
  would ask about, and the tool decides:
  - in Manual, every request becomes a card;
  - in Auto, a request that is not locked is allowed at once and recorded, and a locked one becomes a card.
- Full runs without the tool and without cards, as before.

### 2. The locked actions

In Auto, a card is raised for:

1. **The program's own settings and data:**
   - writing to the data directory (the database, `config.toml` and every file under the home);
   - the GUI password's hash file and the Engine token;
   - a command that runs the program's own setting, scheduling, project or advisor commands
     (`agimaestro config`, `schedule`, `project-settings`, `apply-policy`, `advisor`, `engine`, `gui`, `mcp`, `notify`,
     `register`, `init`, `setup`);
   - a command that touches `AGI_MAESTRO_ROLE` or `AGI_MAESTRO_HOME`.
2. **Anything outside the workspace folders:** writing a file outside the listed folders, or a command whose working
   directory or named paths are outside them.
3. **The computer's own settings and software:**
   - scheduled tasks and services (`schtasks`, `sc`, `systemctl`, `launchctl`, `crontab`);
   - the registry and environment variables (`reg`, `setx`, `Set-ItemProperty` on a registry path);
   - system package managers and global installs (`winget`, `choco`, `scoop`, `msiexec`, `apt`, `dnf`, `brew`,
     `npm -g`, `pip` outside a virtual environment);
   - firewall and user accounts.
4. **Git history that cannot be recovered:**
   - `push --force` / `-f` / `--force-with-lease`, `push --delete` and `push :<ref>`;
   - `branch -D`, `reset --hard` on a pushed branch, `filter-branch` / `filter-repo`;
   - `reflog expire`, `gc --prune=now`, `tag -d` followed by a push.

**What a file path and a command each prove.** For a file change the path is known, so the rule is exact. For a
command it is a match on the command's text: a command can reach a locked target indirectly, for example through a
script it runs. So Auto is a convenience, not a lock. Manual is the mode that guarantees a card for everything, and
Read stays the default. The Settings screen says this next to Auto, as ADR 0019 §3.5 already does.

### 3. A card does not stop the advisor

- **The short wait.** When a card is raised, the permission tool waits up to **two minutes** for an answer.
  - An answer in that time is applied at once (allow, allow for this turn, deny), as in ADR 0019 §3.3.
  - The wait does not count against the turn's time (§5).
- **After the short wait**, the tool answers the CLI with a denial whose message says: the action was sent to the
  owner for approval and has not run; continue with the rest of the task without it, and list it in the final answer.
  The advisor goes on working. The card stays **waiting**.
- **A waiting card after its turn ended.** The card keeps the turn, the conversation, the exact tool and input, and a
  nonce.
  - **When the owner allows it,** the program starts a **continuation turn** in the same conversation. It is an
    ordinary panel turn in the conversation's mode, recorded with the card, and needs no new password: the card's
    answer already needed the window or the password.
  - Its prompt tells the advisor that this action is now approved once. The advisor must first check that the
    situation is still the one it asked about, then do exactly that action, or say why it did not.
  - The permission tool allows the matching request (the same tool and the same input) once, without a new card.
  - If the conversation already has a turn running, the continuation turn starts after it.
- **Denial** of a waiting card records the answer. If its turn still runs, nothing changes for it; if its turn ended,
  no continuation turn starts.

### 4. How long a card waits

- **A Critical setting:** `[advisor] card_expiry`, one of `10m`, `1h`, `24h` or `never`. The default is **`never`**: a
  card waits until the owner answers it.
- When the time passes, the card closes **expired**, and its action never runs.
- An Engine restart **no longer denies** waiting cards. The CLI process of a running turn ends with the Engine, so its
  waiting cards become cards of an ended turn (§3).
- **Stopping a turn** by the owner still denies its cards: stopping is the owner's answer.
- **A waiting card is an alert** (ADR 0019 §1). The bell shows it with the turn and the action, and it is sent through
  the notifications, so a webhook (when the owner sets one) carries it off the machine. Its remedy is the card itself.

### 5. The turn's time

The turn's timeout (`advisor ask --timeout`, 600 seconds by default) counts only the time the advisor works. Every
short wait of §3 is added to the turn's deadline. A turn cannot run forever: the sum of its short waits is bounded by
ten cards (twenty minutes); after the tenth, a new card answers the CLI at once with the denial of §3 and waits for
the owner without the short wait. The turn's own MCP token (ADR 0019 §3.3) is its lease, so it covers that budget too:
it lives the timeout, the subprocess grace and the twenty minutes of waits, or a turn that spent its waits on cards
would lose its token — and every later card with it — while the CLI was still running.

### 6. Publishing reports to the repository

- **A project setting, off by default:** `report_publish` (`off` or `on`). The folder is `report_publish_path`
  (default `reports/agi-maestro`; it was `Raporlar/agi-maestro` until ADR 0026, and a project registered before keeps
  what it has) and the branch is `report_publish_branch` (default `agi-maestro-reports`).
- **Turning it on is a Critical change** (the password). The dialog names the repository's remote and its visibility.
  - When the repository is **public**, the dialog warns, in both languages, that everyone can read the report,
    including findings that are not fixed yet. It asks for a second, explicit confirmation.
  - The program reads the visibility with the computer's own `gh` (`gh repo view --json visibility`). If it cannot
    read it, it treats the repository as public.
- **What is published:** after a run's report is final (the owner's review is not needed), an Engine job
  `report_publish` writes:
  - `<path>/<run_id>/review-report.md` and `findings.json`;
  - an updated `<path>/README.md` listing the runs, newest first. A `README.md` the program did not write is never
    replaced: the index is then `<path>/AGI-MAESTRO-REPORTS.md`.

  Both files pass the program's redaction first: secrets, tokens, absolute paths of the owner's machine and the
  owner's user name are masked. The job refuses to publish a file whose redaction fails.
- **How it is published:**
  - The job builds the commit with git's plumbing (`hash-object`, `mktree`, `commit-tree`) on top of the remote
    branch, so the owner's working tree, index and current branch are never touched.
  - It pushes with the computer's own git credentials, without force. A rejected push fetches and retries up to
    three times.
  - The commit author is the repository's configured git user; the message names the run.
  - The default branch is separate, so publishing never conflicts with the owner's work. The owner can set it to the
    default branch.
- **When a push fails**, for example with no network or no credentials, the job parks with the reason and an alert. A
  later run's job publishes every unpublished run of the project.
- Nothing is published for a run of a project whose setting was off when the run finished. Turning the setting on
  later publishes only runs that finish after that.

## Consequences

- The owner can leave the advisor working and approve its locked actions later, from the bell or the phone. Approved
  work continues in a new turn instead of being lost.
- Auto becomes the mode for unattended work, with the owner's own list of what stays locked. Its limit is said
  plainly: a command's text is matched, not its effects.
- An audit's findings can live beside the code they describe. In a public repository they are public, and the program
  says so before it publishes anything.

## What the gate checks

- Manual: a card answered in the short wait runs at once; an unanswered card lets the advisor finish its turn without
  the action, and allowing it later starts a continuation turn that runs it once; a replayed or second-tab answer
  runs nothing.
- Auto: a workspace edit and an ordinary command run without a card; each locked class of §2 raises a card.
- `card_expiry`: `10m` expires a card, and `never` keeps it waiting across an Engine restart.
- The turn's deadline grows by its short waits.
- Report publishing: off by default; turning it on needs the password and, for a public repository, the second
  confirmation; a run publishes redacted files to the branch without touching the owner's checkout; a failed push
  parks and is retried by the next run.
