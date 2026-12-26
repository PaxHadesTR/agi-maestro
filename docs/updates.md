# Updates

This page is about the program keeping itself current. It explains what you see, what happens while an update runs,
what a rollback does, and what an update never touches. The decision behind it is
[ADR 0025](adr/0025-the-program-looks-after-itself.md) §5.

## Where the program came from

The program does not carry a download address inside it. At a check it looks up how it was installed:

| How it was installed | What is asked |
|---|---|
| `uv tool install`, `pipx install`, `pip install git+...` | the repository the installer recorded next to the installed package (the PEP 610 `direct_url.json`, plus uv's or pipx's own receipt), with the branch, tag or commit you asked for |
| a copy installed from a clone (`pip install .`) | the clone's `origin`, through the clone: the branch it is on, and — while the copy's files are still the folder's files — the commit it is |
| the program started from a clone (`pip install -e .`) | the clone's `origin`, through the clone: the branch, the commit and the address of the remote |

That record is the only place the program asks. If it has none — an install from a package index, a folder that is
gone or is no Git checkout with an `origin` — there is nothing to ask, and the check says so, together with the
command that gives you a working installation again.

A copy installed from a clone is its own kind (`clone`). `pip install .` copied the files into the environment and
recorded only the folder, so the installed files are compared with the folder's: the same content, line endings
ignored, means the copy is the checkout's `HEAD`; different content means the folder has changed since the install (you
ran `git pull` there, for example). What runs is then no commit the program could put back if an update failed, so it
starts none: the answer is `UNSUPPORTED` and names the one command that settles it, `python -m pip install <folder>`.

Credentials in a repository address are removed before anything is stored, logged or shown. A private repository you
installed from with a token in the URL is named without the token, everywhere.

## The three modes

`[update] mode` in `config.toml` decides what happens after a check.

| Mode | What you see |
|---|---|
| `notify` (the default) | An alert with a button when a newer version exists. Nothing is installed until you press it. |
| `auto` | The program installs a newer version by itself, when no job is running. You still get an alert, after the fact. |
| `off` | No check at all, and nothing is written about updates. |

A typo in the table is a configuration error, not a silent default: a misspelled key must not quietly turn an update
mode into the one that installs new code.

## What a check says

Once a day the program asks the origin for its release tags. If the project publishes tags like `v1.4.0`, the newest
one is compared with the version you have, in the usual version order, so `v1.10.0` is newer than `v1.9.0` and a
release is newer than its own pre-releases. If there are no release tags, the newest commit of the branch you
installed from is compared with the commit you have.

| Answer | Meaning |
|---|---|
| `UP_TO_DATE` | What you have is the newest the origin offers. |
| `AVAILABLE` | Something newer exists; the version or commit is named. |
| `PINNED` | You asked for one exact tag or commit at the install, so no newer version is offered. A revision the program installed itself is not your pin: it is remembered in `update-state.json` (`own_revision`), and that installation keeps following its branch or release channel. |
| `UNSUPPORTED` | There is no origin to ask: a package index, a folder that is gone, or a folder that is no checkout with an `origin` remote. A copy installed from a clone also says this when the folder has changed since the install, with the one command that settles it. |
| `ERROR` | The question failed. When it failed because the machine is offline, what was known before is kept, and nothing is raised. |

A version that was installed and then rolled back is remembered, and is not offered again automatically. You can still
ask for it by hand.

## What happens during an update

An update is done by a small helper that runs outside the environment it replaces. That matters: the installer
rewrites the files the running program lives in, so the program itself stops first and the helper — a copy of a script
that imports nothing from the program — does the work.

1. The helper takes a lock, so two updates cannot run at once.
2. A verified database backup is made first: a copy that is opened and checked, not just written. If that fails, the
   update does not begin.
3. The Engine is asked to stop through its usual stop file, and the helper waits for it to go away. If it does not
   stop in time, the update ends and **nothing has been changed** — a running Engine is a reason to keep the old code,
   not to install over it. The icon next to the clock is closed too, because it runs from the files that are replaced.
4. The install runs with the tool that installed the program: `uv tool upgrade` for uv, `pipx upgrade` for pipx,
   `pip install --upgrade` in the same environment for pip, and `git fetch` plus a fast-forward merge for a checkout.
   A copy installed from a clone gets that same fetch and fast-forward in its folder, and is then installed again from
   that folder (`pip install <folder>`) with the Python of its environment.
5. The Engine is started again, and the helper waits until `engine.json` shows a live Engine of the new build.
6. The result is written, the lock is released, and that result is what your alert or card shows once.

If the program was not running before the update, it is not started afterwards either: it was off, and it stays off.
The new code is checked another way instead — the command line answers `--help`, the package imports, and the
database passes its own integrity check.

Under a service manager the helper is started so that the unit's exit cannot kill it halfway: systemd stops the
whole process group of a unit, and the helper waits for exactly that exit. When `systemd-run` is on the machine the
helper is a transient unit of its own (`systemd-run --user --collect --quiet`), and the plan's start command is the
manager's own (`systemctl --user start agimaestro-engine.service`, `launchctl kickstart -k`), so the new code comes
back as the supervised Engine and not as a second, unsupervised one. Without `systemd-run` the program does not
start a helper that would be killed with the unit: it reports that in the blockers and names `agimaestro update`,
which you run from a terminal. launchd and the Windows logon task do not kill a child with their main process, so
there a new session is enough.

The Engine also compares the installed commit, not only the version number (`updates.build_id`, recorded as `build`
in `engine.json`): code that was pulled, or an environment that was upgraded by hand under the same version, is
running after the next pass. A copy installed from a clone is identified by the content of its installed files, so the
clone moving without an install is not new code and an install of it is. A build that changes twice inside a minute is
a Git operation in progress, so the Engine waits until it has been still for thirty seconds, and it drains its jobs
first exactly as a version upgrade does.

Everything is written down: a plan before the first change, a result document that is replaced after each step, and a
plain log. They live in the data directory, under `update/`, one set of files per update id. No secret is written to
any of them.

## What a rollback does

If anything fails after the install began — the installer's own error, an Engine that never answers, a check that does
not pass — the old code is put back:

- the exact commit that was installed before, through the same installer;
- the database backup, **but only when the schema version changed**. If the new build had migrated the database and
  the old one cannot read it, the backup is restored. The file the new build produced is not deleted: it is kept
  beside the restored database under a name with `.newer-` in it, in case you want to look at it. The database's
  `-wal` and `-shm` companion files are removed first, because they belong to the file being replaced;
- the Engine is started again, and the helper waits for it to answer.

For a checkout, the rollback is `git reset --keep` to the previous commit, never `--hard`: work you had uncommitted
stays where it is. A copy installed from a clone gets the same reset, and is then installed again from its folder.

The result of that update says `ROLLED_BACK`, the reason is kept, and the version that was rolled back is remembered
so that it is not tried again automatically.

## What is never touched

- **Your `config.toml`.** No update rewrites a setting, and `auto` mode never edits the file either.
- **Your code.** An update replaces the program, never a repository you audit. The program does not rewrite its own
  source, and it does not apply a fix to itself.
- **A checkout with uncommitted changes.** That is a blocker, not a stash: nothing is hidden and nothing is thrown
  away.
- **A checkout on another branch.** If the checkout is not on the branch its remote treats as default, the update does
  not start.
- **A virtual environment `.gitignore` does not cover.** The README creates `<checkout>/.venv`, git ignores it, and it
  is never a change and never a blocker. One that is not ignored is named as what it is, with the line to add to
  `.gitignore`, instead of being reported as your work.
- **Another origin.** The address comes from your installation record and nowhere else. A check never follows a
  redirect to a different repository, and no address is built into the code.
- **A running job.** An update waits: a job that is halfway through an audit or a fix is not interrupted for an
  installation that can happen a minute later.

## For a person looking at it

- `<data directory>/update-state.json` holds the last check: the origin it used, what is installed, what is
  available, the status and the reason, the versions that were rolled back, the last result, `own_revision` (the
  revision the program installed itself, so that it is not read back as a pin of yours) and `branch` (the branch the
  check followed when the origin publishes no release tag, which an install keeps in its URL).
- `<data directory>/update/update-<id>.log` is the helper's own log: one line per step, with a command's output
  shortened and scrubbed.
- `<data directory>/locks/update.lock` is the update lock. It is an operating-system lock, so it disappears with the
  process that held it, however that process ended.
- A database backup taken before an update is in `<data directory>/backups/update/`.
