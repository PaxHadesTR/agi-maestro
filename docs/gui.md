# The GUI

The GUI is a local web application served by the Engine on its existing listener
([ADR 0018](adr/0018-gui.md) §1). It is plain HTML, CSS and JavaScript shipped as package data: no build step, no
dependency, and nothing loaded from the network. This page says how it is opened and protected, which routes it uses
and what each decision does; [gui-design.md](gui-design.md) describes the screens.

## Opening it

- `agimaestro gui` reads the port from `engine.json`, prints `http://127.0.0.1:<port>/ui/` and opens the default
  browser. `--no-browser` prints the URL without opening anything.
- `agimaestro gui` opens the window: the Engine is what serves it, so a stopped Engine is started the way
  `engine start` starts it (`runner.ensure_engine`) and the command waits for `engine.json`, which carries the API's
  port. A start that fails prints the reason and the Engine's log path and exits **4** (refused).
- `--no-start` refuses instead (exit **4**) when the Engine is not running, and so does `[engine] api = false`, which
  turns the listener off: there is nothing to serve the page.
- `engine install` offers, as one more yes/no question (default no), to create a launcher that runs `agimaestro gui`:
  a Start Menu shortcut on Windows, a `.desktop` entry in `~/.local/share/applications` on Linux, and nothing on
  macOS (the command is printed instead). `engine uninstall` removes it again.
- On Windows the Engine starts the notification-area icon automatically when it starts ([ADR 0026](adr/0026-ready-for-a-first-time-user.md) §8).
  Click the icon to open the GUI (it starts the Engine first if stopped). Right-click it to start, stop or restart the
  Engine. Turn the icon off with `[tray] enabled = false` (Settings, "Icon next to the clock").
- The listener binds `127.0.0.1` only. There is no remote access and no desktop wrapper; the notification-area icon is
  a process of its own, not a wrapper ([ADR 0022](adr/0022-tray-icon.md)).

## The password

The first visit shows only the screen that sets the password, before anything else. Setting it raises a
`GUI_PASSWORD_SET` notification on every channel, and the GUI always shows when it was set.

- **The one-time setup token:** `agimaestro gui` writes `gui-setup-token` in the data directory (32 random bytes in
  URL-safe base64, readable by the user only, the way `engine-token` is written) and opens
  `http://127.0.0.1:<port>/ui/#setup=<token>`. The fragment is never sent to the server, so the token stays out of
  every request log; the page keeps it in `sessionStorage` and removes it from the address bar with
  `history.replaceState`. Only the owner's own OS user can read the file, so a process that reaches the page first
  cannot set the password: `POST /ui/api/password` without the token is `403 setup_token_required`, checked before
  the rules, and `GET /ui/api/state` only says `setup_token_required`. The token is deleted when the password is set
  and by `gui --reset-password`, and the next `agimaestro gui` issues a fresh one. Under `AGI_MAESTRO_ROLE=advisor`
  the URL carries no fragment: the advisor must not be able to set the owner's password.
- **The rules:** at least 8 characters, not one repeated character, not an ascending or descending run of letters or
  digits (`12345678`, `abcdefgh`, `87654321`), and not one of the hundred most common passwords (a built-in list,
  compared lower-cased). A refusal names the rule that failed: `too_short`, `repeated`, `run` or `common`.
- **Storing it:** only an scrypt hash (`hashlib.scrypt`, a random 16-byte salt, `n = 2^15`, `r = 8`, `p = 1`,
  `maxmem` set for those parameters) in `gui-password.json` of the data directory, readable by the user only, the way
  `engine-token` is written. The first visit creates that file exclusively (`O_CREAT | O_EXCL`, owner-only mode), so
  two first visits that race produce one password: the loser gets `409` without a session and without a second
  notification. The password itself is never stored, never logged and never served.
- **Changing it:** in the GUI, with the current password. Every other session ends at once, and the browser that
  changed it gets a fresh cookie.
- **Forgetting it:** `agimaestro gui --reset-password` on a terminal. It is human-only (an interactive terminal and
  the typed confirmation `gui reset-password`, refused under `AGI_MAESTRO_ROLE=advisor`): it deletes the password,
  clears the lock, deletes the setup token, bumps the epoch so every session ends, and raises `GUI_PASSWORD_RESET`.
  The next `agimaestro gui` issues a fresh token, and the next visit sets a new password.

The hash file is treated as readable by a same-user process, so the password's own length is its defence against
guessing. That is the same boundary [ADR 0007](adr/0007-trust-model.md) draws: an agent with arbitrary shell access as
the owner is out of scope, and an agent that only drives a browser, MCP or the bearer token is in scope.

## The lock

Five wrong passwords — at sign-in, at a password change, or at a critical decision — lock sign-in and decisions for
fifteen minutes from the fifth. While the lock is on, every check fails with `locked` and the time it ends, and no
scrypt work is done at all. A correct password resets the counter.

The counter lives in `gui-lock.json` of the data directory, so an Engine restart keeps it. Locking raises a
`GUI_LOCKED` notification: an agent can trigger the lock on purpose, which delays the owner and never lets the agent
decide, and the notification says it happened.

## Sessions

A correct password gives a session cookie:

```
agm_session=<32 random bytes, URL-safe base64>; HttpOnly; SameSite=Strict; Path=/
```

No `Secure` (the GUI is plain HTTP on loopback) and no `Domain`. The Engine keeps only the SHA-256 of the cookie value,
in memory: `sha256(value) -> {created, last_used, epoch}`. A session ends

- after 12 hours without use,
- 7 days after creation in any case,
- when its epoch is older than `gui-epoch` (a password change, `gui --logout-all` and `gui --reset-password` bump it),
- on `Sign out`, and
- when the Engine restarts, because the store is memory only.

The bearer token never creates a session, and no route mints one without the password.

## The elevation window

A correct GUI password opens a window of ten minutes for that session ([ADR 0019](adr/0019-full-control-from-the-gui.md)
§2.2). It opens at sign-in, at a `critical` or `offmachine` operation's commit, and at `POST /ui/api/elevate`; the
window is what lets the advisor's permission cards be answered and an acting advisor turn be started without asking
again (see [The advisor's permission modes and its cards](#the-advisors-permission-modes-and-its-cards)).
`GET /ui/api/state` answers it as `elevated_until`.

- **It never skips a password.** A `critical` or `offmachine` operation asks for the GUI password every time, window
  or not: the window is not a second factor and not a shortcut.
- **It belongs to one session.** Signing out, the lock of ADR 0018 §3 and the end of the session (twelve hours idle,
  seven days, an epoch bump, an Engine restart) close it, and another session's password never opens this one's.
- **A wrong password at `elevate` counts** toward the same persisted counter as sign-in: five lock the GUI for
  fifteen minutes and raise `GUI_LOCKED`.

## What the bearer token can and cannot do

- **Can:** read every `GET /api/v1/...` document and open the event stream, and start an audit or cancel a job
  (`POST /api/v1/jobs`, `POST /api/v1/jobs/<job_id>/cancel`).
- **Cannot:** sign in to the GUI, create a session, or reach any `/ui/api` route that needs one. It also cannot carry
  an `Origin` header: a bearer-token request with any `Origin` is `403`, as before.
- A session cookie can read the same `GET /api/v1/...` documents and the event stream, and may carry the exact
  same-origin `Origin`. It cannot use the two `POST` actions: they stay bearer-only in this part. A stream that
  authenticates by the cookie checks only the session on every poll: a bearer token that did not authenticate is not
  a credential, so it never ends a cookie stream.

## The routes

| Route | What it does |
|---|---|
| `GET /ui/` and `GET /ui/<path>` | The packaged files: `index.html` for `/ui/` and for any path without an extension (client-side routes), a fixed MIME map for `.html`, `.js`, `.css`, `.json`, `.svg`, `.png` and `.woff2`, and `404` otherwise. A resolved path must stay inside the directory, and a symlink is refused |
| `GET /ui/api/state` | `{"password_set", "password_set_at", "signed_in", "locked_until", "elevated_until", "setup_token_required"}`; no session needed and nothing secret. `elevated_until` is when this session's elevation window ends, or null when it is closed; `setup_token_required` says the first visit needs the token `agimaestro gui` printed, and the token itself is never in an answer |
| `POST /ui/api/password` | `{"password", "setup_token"}`: set the password when none is set, raise the notification and sign in. `403 {"error": "setup_token_required"}` without the one-time token, checked before the rules; `409` when one is already set, `400` with the rule code when it breaks a rule |
| `POST /ui/api/session` | `{"password"}`: sign in. `401 {"error": "wrong_password", "attempts_left"}` or `423 {"error": "locked", "locked_until"}` |
| `POST /ui/api/logout` | End this session and clear the cookie |
| `POST /ui/api/elevate` | `{"password"}`: a correct password opens this session's ten-minute elevation window and answers `{"elevated_until"}`. A wrong one counts toward the same lock as sign-in |
| `POST /ui/api/password/change` | `{"current", "new"}`: needs a session; every other session ends |
| `POST /ui/api/ops/preview` | The operation framework's preview: the same body, registry and answer as `/ui/api/decisions/preview`, which stays as its alias |
| `POST /ui/api/ops/commit` | The operation framework's commit: the same body, registry and answer as `/ui/api/decisions/commit`. A `routine` family commits with the session alone; `gui.logout_all` also answers a fresh cookie |
| `GET /ui/api/projects/discover` | `{"projects": [{"project_id", "name", "folders", "config_file", "registered", "project_key"}], "count"}`: the list `agimaestro discover-projects` prints, each item marked with the project already registered for its folders (by resolved path). Needs a session, and it is never under `/api/v1` |
| `POST /ui/api/alerts/<id>/dismiss` | Store one dismissal: the alert stays in the bell with `dismissed: true` and stops counting. Needs a session |
| `POST /ui/api/alerts/<id>/restore` | Remove one dismissal, so the alert counts again. Needs a session |
| `POST /ui/api/usage/quota-refresh` | `{"at", "samples": {pool: count}, "written", "backends", "errors", "reason", "cached"}`: re-reads every installed backend's quota now and records the samples, so the Usage screen's refresh button shows what the readers answer now. Needs a session; a second call within 60 s answers the last answer with `cached: true` |
| `POST /ui/api/folders/pick` | `{"start", "title"}` → `{"status": "PICKED", "path"}`, `{"status": "CANCELLED"}` or `{"status": "UNAVAILABLE", "reason"}` (`NO_DISPLAY`, `NO_DIALOG`, `TIMEOUT`, `FAILED`): the operating system's own folder window on the Engine's machine, opened by a child process and answered when it closes. One window at a time (`409 {"error": "busy"}`), five minutes at most. Needs a session |
| `GET /ui/api/folders?path=<p>` | `{"path", "parent", "roots", "home", "folders": [{"name", "path", "repo"}], "truncated"}`: the form's own folder list, used when the window above says `UNAVAILABLE`. Only folders, sorted ignoring case, at most 500, hidden ones left out. No path is home; a folder that cannot be read is `400`. Needs a session |
| `GET /ui/api/folders/describe?path=<p>` | `{"path", "exists", "folder", "repo", "repo_root", "branch", "suggested_key", "suggested_name", "registered_as"}`: what the program sees while the owner types a path, and the key `register` would give it. Never a `400`. Needs a session |

Every `/ui/api` non-`GET` needs `Origin` exactly `http://127.0.0.1:<port>` or `http://localhost:<port>` **and**
`X-AGI-Maestro: 1`, else `403`; a body is at most 16 KiB (256 KiB for a preview or a commit
under `/ui/api/ops/` and `/ui/api/decisions/`). Every `/ui/` answer carries the exact CSP of ADR 0018 §1,
`X-Frame-Options: DENY`, `X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and
`Cache-Control: no-store`. The `Host` check is unchanged and unconditional: `/ui/` included.

## The bell

A bell in the header lists the program's warnings and errors with their remedies ([ADR 0018](adr/0018-gui.md) §2).
It reads `GET /api/v1/alerts`, the same document the MCP tool `agimaestro_alerts` returns, and shows the count of the
alerts that are not dismissed, per severity. An alert can be dismissed and restored, in the bell and on its own
screen, `/ui/alerts`.

- **What it lists:** every alert with its severity, its English `title`, the facts the program recorded (`detail`,
  scrubbed like `jobs show`) and its remedy. The GUI localizes by `code` and fills the sentence from `params`; the
  advisor reads `title` and `detail`.
- **What the owner does with one:** `remedy.screen` is the route where the owner acts (a run, a job, a project, the
  Usage screen, the Models screen, the Engine screen or the Settings screen), and `remedy.command` is the terminal
  command when the fix is human-only. The GUI never runs that command.
- **When the fix is a GUI operation:** `remedy.operation` carries `{"family", "payload", "label"}` — one of the
  Routine families of [ADR 0019](adr/0019-full-control-from-the-gui.md) §2.1 — so the bell offers the operation
  instead of a command: the GUI previews it under `/ui/api/ops/preview` and commits it under `/ui/api/ops/commit`,
  with the session alone. A parked job is resumed (`jobs.resume`), an audit whose verification worker crashed is
  requeued (`verification.recover`), an audit that failed or a lost process is started again (`audit.start`), and a
  failed notification is tested again (`notify.test`). An alert whose fix is a screen alone — a report waiting for
  review, a parked verification — carries no operation.
- **Dismissing and restoring:** `POST /ui/api/alerts/<id>/dismiss` and `/restore`. A dismissed alert stays in the
  list, greyed out, and does not count. An alert whose facts change gets a new id, so it shows again on its own: a
  dismissal hides the id it names and nothing else.
- **Nothing is stored but the dismissals:** the document is built from the program's own records on every read, so
  the bell can never show a fact the program no longer holds.

## Publishing reports into the repository

A project can publish each finished run's report into the audited repository as ordinary files ([ADR 0020](adr/0020-waiting-cards-and-report-publishing.md) §6).
The option is off by default, because a report can carry sensitive information.

- **The project's Settings tab** carries the switch, the folder and the branch, under "Published reports":
  `report_publish` (`off` or `on`), `report_publish_path` (a relative POSIX path inside the repository,
  `reports/agi-maestro` by default) and `report_publish_branch` (a valid git branch name, `agi-maestro-reports` by
  default). The group carries the warning in both languages: in a public repository everyone can read the report,
  including the findings that are not fixed yet.
- **Turning it on is a Critical change**, so the confirmation asks for the GUI password. Its preview names the
  repository's remote and its visibility, read with the computer's own `gh` (`gh repo view <owner/repo> --json
  visibility`). A public repository — and one whose visibility cannot be read, which is treated as public — carries
  the warning and a second, explicit confirmation (`confirm_public`); the commit is refused without it, and the
  dialog's checkbox re-runs the preview so the token covers the answer the owner gave. A repository with no `origin`
  remote is refused, with the command that adds one.
- **A project's own `README.md`** in the folder is kept; the index of the reports is then `AGI-MAESTRO-REPORTS.md`.
- **The run screen** shows the publication: `published` with the branch and the commit that carried the files,
  `pending` while the job waits, or `parked` with the reason the push failed and a link to the job that owns it.
- **The job screen** of a `report_publish` job lists the runs it published and the branch they went to.
- **A parked publication is an alert** (`report_publish_failed`), with the job as its remedy: resuming it publishes
  every unpublished run of the project, and the next run's job tries again by itself.

## Editing the routing table: pins, and applying a table once

The Models screen carries an "Edit table" mode (TR "Tabloyu düzenle") that edits the routing table by hand
([ADR 0011](adr/0011-backend-interface-and-dispatcher.md) §11). It works on the candidates the program itself would
accept — `GET /api/v1/models` answers them under `routing_candidates`: a model is offered only when it is `ACTIVE` in
the latest discovery snapshot, has a complete gate run and is allowed by the policy, and each one is shown with its
family, its published index (marked when the value is the line's rather than that effort's own), its measured
latency and the quota left in its pool.

- **One list per tier**, in the order the dispatcher tries the candidates: add an eligible model, remove one, move it
  up or down, and mark the ones to keep with the pin toggle. Every control is a real button, checkbox or select, so
  the mode is keyboard reachable, and the list is an ordered list with the tier's name as its label.
- **"Save as pins" (TR "Sabitleme olarak kaydet")** is the `routing.pins.set` family: the whole `[routing.pins]`
  table of `config.toml` in one critical operation, written through `config_edit` (the writer the Settings screen
  uses) after the preview shows every tier before → after. The pin is persistent: the automatic ranking fills the
  places the pins leave open, and every later proposal keeps the pins first. A new proposal is built at once, and
  automatic approval activates it when it is on, so the table follows the pins without a sync.
- **"Apply once" (TR "Bir kez uygula")** is the `routing.table.apply` family: the tiers whose list changed become a
  manual proposal (`create_manual_proposal`, the ordered candidates of each tier) and are approved in the same
  critical operation, so one confirmation and one password carry out one decision. Its note says plainly that the
  next automatic proposal may replace this table unless its models are pinned. The preview is the manual proposal's
  own dry run, so a candidate the table could not be activated with is refused before the password is asked.
- **A pin cannot be used now** is a warning in the preview, a line in the tier's rationale and the
  `pinned_model_unavailable` alert (en/tr): the pin stays in `config.toml` and the automatic ranking fills its place
  until the model is usable again. A `[routing.pins]` table that no longer reads is that alert too, with the message
  the file needs.
- **The terminal keeps both**: `agimaestro models pin`/`unpin`/`pins` write and show the same table, and
  `agimaestro models proposal create --set TIER=REF` (repeated for one tier) builds the same ordered list. The
  Settings screen does not list `[routing.pins]` among its tables, because its forms edit a table of scalar settings
  or a map of tables, not an ordered list per tier: the edit mode and the three commands are the way in.

## The remote embedding provider

Settings → Integrations → "Bulgu eşleştirme" carries the embedding choice and the provider the owner adds
([ADR 0021](adr/0021-optional-remote-embedding-providers.md) §2). The program never selects `remote` itself.

- **The choice** offers `deterministic`, `local` and — only when a provider is configured — `remote`, and the card
  shows the current one, the model, the provider's name, whether it is interchangeable with the local model and
  whether its daily limit is reached. Saving it is the `embeddings.set` family, `offmachine` and password-gated.
- **"Add a provider"** is the form: the name, the preset (Cloudflare Workers AI, OpenAI, Google Gemini, Mistral or
  Custom), the Cloudflare account id (only for that preset), the address and the model (only for Custom), the key in a
  password field and the daily limit. The key is read once and cleared before the preview opens; nothing in the page
  keeps, logs or echoes it. The form's note says what the confirmation will do.
- **The probe result** is the confirmation's own: the preview embeds two fixed probe texts and names the vector's
  size, the time the call took and what one audit's matching would send — the texts, their redacted length, the
  requests and a rough token count against the daily limit. When the remote model's family is the local pinned model's
  family (`bge-m3`), it also embeds the 20 calibration texts with both and says whether the two are interchangeable
  (every cosine at least 0.99). Nothing is stored before the commit.
- **The public-data warning** is on the card and in the confirmation: a finding's text — its title, its check, its
  file and a redacted snippet — leaves the machine for this provider, with the repository path, the machine's paths
  and the user name masked first.
- **"Remove the provider"** is the `embeddings.provider_remove` family: it deletes the key file and the record and
  returns the choice to `local`.
- **The project's Settings tab** carries the `embeddings_remote` switch (`allowed` or `never`): a project set to
  `never` sends nothing and uses the local model, and the deterministic method when that is not available.
- **A failure or the daily limit is an alert** (`embedding_remote_failed`), with the Settings screen as its remedy;
  matching kept working either way, and the run's report says which method matched.

## The decisions

The decisions of [ADR 0018](adr/0018-gui.md) §3 are the families `findings.decide`,
`findings.unmerge`, `learning.undo`, `execution.authorize`, `execution.resume`, `project.settings`, `config.set`,
`config.reset`, `routing.proposal.approve`, `routing.proposal.reject`, `routing.restore`, `routing.deactivate`,
`routing.auto_approve`, `rubrics.approve`, `rubrics.revoke`, `suppressions.approve`, `suppressions.revoke`,
`learning.disable`, `learning.enable` and `delivery.start`, under `/ui/api/decisions/preview` and `/commit`, with the
advisor's proposal cards under `/ui/api/advisor/proposals`; [api.md](api.md#the-decisions) has the contract.
`execution.authorize` and `execution.resume` are the terminal's `approve` and `approve --exec` shown in the GUI: the
same findings, the same
warnings and the same code path, and an authorization's approval token is never returned. `project.settings` is
`project-settings set` with the same keys and the same validation — including the three report-publishing keys of
[ADR 0020](adr/0020-waiting-cards-and-report-publishing.md) §6, whose preview names the repository's remote and
visibility and asks for a second confirmation when it is public — and `config.set` and `config.reset` change one
setting of `config.toml` each, through `config_edit`, which keeps every other line and comment and reads the result
back before it replaces the file ([cli.md](cli.md#the-configuration-file) lists the tables). `config.set_table`
replaces one whole table the same way — an array of tables (`[[rubrics]]`, `[[benchmarks]]`, `[[ui_flows]]`) or a
family of dotted tables (`[profiles.<name>]`, `[backends.<name>]`, `[budget.<kind>.<pool>]`,
`[quota.reserve.<pool>]`) — with the value exactly as `GET /api/v1/settings` shows it. The routing families
are `agimaestro models proposal approve|reject`, `models restore`, `models deactivate` and `models auto-approve`, and
their confirmation names the same tier changes the terminal shows. `rubrics.approve`, `rubrics.revoke`,
`suppressions.approve` and `suppressions.revoke` show the exact content being approved — every rule or suppression
entry with its text as data — and the sha256 the approval pins, so a file that changes between the confirmation and the
click is `409 state_changed`. `learning.disable` and `learning.enable` take the scope the terminal takes: every project,
or one. `delivery.start` is `execute-approved --deliver-exec`: the confirmation names the execution, the project's
delivery mode, the merge blockers and the findings the branch fixes, and says that the branch is pushed to the
project's remote (and merged when the mode is `auto_merge` and nothing blocks); the commit creates the review branch,
runs the project's tests, queues the `delivery` job with the trigger `gui` and answers the delivery state, never a
token. A path under `/ui/api/decisions/` other than `preview` and `commit` is `404`, and nothing on the never-over-HTTP
list of [api.md](api.md) has a route.

**The operation framework and the Routine operations** ([ADR 0019](adr/0019-full-control-from-the-gui.md) §2) are
here too. Every family carries a class — `routine`, `critical` or `offmachine` — in the preview's answer, and
`critical` stays `class != "routine"` for the GUI of ADR 0018. `POST /ui/api/ops/preview` and `/commit` are the
decision routes' own mechanics, registry and answers, and the decision routes stay as their aliases. A `routine`
family commits with the session alone; a `critical` or `offmachine` one still needs the GUI password. The ten Routine
families are `audit.start`, `schedule.run_now`, `jobs.cancel`, `jobs.resume`, `verification.recover`,
`maintenance.backup`, `maintenance.integrity_check`, `maintenance.prune`, `notify.test` and `gui.logout_all`: each runs
the terminal command's own code path, and each preview says exactly what will happen — the project and the profile an
audit will use, the schedule and its cron, the job and the reason it waits, the run and its verification queue row,
the database and its size, the retention categories and their counts, the channels a test will reach (the webhook by
its scheme and host only), and that signing out everywhere ends every session while this browser gets a fresh cookie.
[api.md](api.md#the-operations) has the contract. `jobs.resume` is the one operation ADR 0019 moves out of the
terminal's human-only list: the reason a job waits is still the owner's to clear, and the confirmation says so.

**Every setting of `config.toml` is a family** ([ADR 0019](adr/0019-full-control-from-the-gui.md) §2.3).
`GET /api/v1/settings` answers one group per table — `keys` for a plain table, `list` for an array of tables, `map`
for a family of dotted tables — and the Settings screen edits each with the family its shape needs: `config.set`
and `config.reset` for one key, `config.set_table` for a whole table. Every one of them is `critical`, so each asks
for the GUI password, and each preview shows the value before and after. The program's own loader for the table is
the validator: a value it would refuse is `400 invalid` at preview with its own message, and the commit reads the
new text back before it replaces the file.

**The terminal's configuration commands are families too.** `schedule.set`, `schedule.enable` and
`schedule.disable` are `agimaestro schedule set|enable|disable`; `project.register` is `agimaestro register` and
`project.remove` disables a project, because the terminal has no command that removes one; `apply_policy.set` and
`apply_policy.remove` are `agimaestro apply-policy set|remove`, with the same flags and the same mutually exclusive
pairs; and `advisor.set` is `agimaestro advisor set`, with its candidate check. Each runs the command's own
function, so the rows and the file are the terminal's, and each preview names what will change — the cron with both
English descriptions, the switch, the project and its audit schedule, the policy's changed fields, the advisor's
backend, model and weekly report. `project.register` takes an optional `key` (without it the folder's own name is
used, made unique against the registered projects), an optional `schedule_enabled` (`false` writes the project's
audit schedule switched off, which is `register --no-schedule`), and the schedule in words — `--daily`, `--weekdays`,
`--weekly <days>`, `--monthly <day>` with `--at HH:MM` — as well as `cron`. Its preview shows the schedule as the
words of `cron.describe` with the cron line next to them (`description` and `cron` on the item), says `off` when the
schedule is switched off, and its commit writes the project's audit schedule row at once, exactly as `register` does.
A key another repository has is refused at the preview, with the same sentence the terminal gives. The APPLY auto-approval policy is a policy change like any other setting: it is
`critical`, it asks for the password, and its confirmation shows every field that moves.

**The quota-spending model operations and the Engine's control** ([ADR 0019](adr/0019-full-control-from-the-gui.md)
§2, part 5) are here too, and every one of them is `critical`: `models.sync`, `models.measure`, `models.probe`,
`models.research`, `models.evidence`, `models.setup`, `models.propose`, `models.dispatch`, `remediations.replan`,
`execution.start`, `engine.restart` and `engine.stop`. Each preview lists exactly what the operation will spend — the
models, the calls each one makes, the quota pool each one draws from and the budget scope — from the program's own
plans, never from a live CLI, and each refuses at the preview what the command refuses: a catalogue with nothing to
measure or probe, a run with nothing to replan, an approval that cannot start an execution. A computer without `agy`
is not one of them: `models.sync` and `models.setup` name the skipped catalogue step and run everything else, exactly
as the terminal does ([ADR 0024](adr/0024-the-advisor-keeps-the-routing-table.md) §1). A
command that runs in the foreground in the terminal runs here as an Engine job (`model_task`, `model_dispatch`,
`remediation_replan`, `model_measure` or `execution`), so the commit answers the job's id and its log instead of
holding the request for the model calls.
`models.dispatch` is `agimaestro model-dispatch`: the task type, the prompt (at most 20 000 characters), the severity,
the execution intent, the operator escalation with its reason, the timeout (10-1800 seconds) and an optional project.
The GUI names no working directory — a project makes the dispatch run in that project's registered path, and no
project makes it run in no repository, which is the dispatcher's own default. Its preview calls no model: it asks the
program's own router what it would do and names the model, the backend, the reason, whether the budget would refuse it,
the timeout, the project and the prompt's length (with its first 200 characters, and never the whole text in an event
or an audit record). The commit enqueues one `model_dispatch` job, which calls `cli.dispatch_routed_task` with the
payload the owner confirmed and keeps the status, the model, the answer and the usage as its result and its log.
`models.setup` is `agimaestro models setup`'s own background path — the `model_measure` job — and `execution.start` is
`execute-approved --background` with the approval the terminal resolves: the confirmation names the approval, its
findings and the fix mode, and the approval token is never returned or logged. `models.research`'s confirmation names
the lines it researches, and the job researches exactly those (every policy-allowed line when none is named, which is
what the terminal command researches). `engine.restart` writes the `engine.restart` request: the Engine drains like
a stop and leaves so that it is started again — under systemd or launchd it exits 75 and the manager restarts the
unit, and otherwise the detached helper that was spawned waits for it and runs `engine start` — so running jobs
keep their leases and resume, and every session ends (sessions live in the Engine's memory): the GUI reconnects
and asks you to sign in again. `engine.stop` stops the Engine without waiting, so
the answer reaches the browser first, and the confirmation says the GUI stops with it and comes back only from the
desktop shortcut or the terminal. Both read `engine.json`: a restart with no Engine running says so (the helper starts
it at once), and a stop with no Engine running is `400 invalid` instead of claiming a stop that would not happen.
[api.md](api.md#the-operations) has the contract.

**The downloads, the installs and the registrations** ([ADR 0019](adr/0019-full-control-from-the-gui.md) §2.1, part
6a) are here too, and every one of them is `offmachine`: `tools.pull`, `embeddings.set`, `embeddings.provider_set`,
`embeddings.provider_remove`, `engine.install`, `engine.uninstall`, `mcp.register` and `mcp.revoke`. Those commands are human-only in the terminal — an interactive
terminal plus a typed confirmation — and the GUI's confirmation plus the GUI password replaces that gate for the GUI
path only; the terminal keeps its gate. Each family runs the function the command runs after its own confirmation, so
the effect is the terminal's: `cli.tools_pull_plan` and `cli.pull_tool_images`, `cli.apply_embedding_choice`,
`cli.install_engine_autostart` and `cli.uninstall_engine_autostart`, `cli.register_mcp_client` and
`cli.revoke_mcp_client`. Each preview names exactly what the confirmation must name. `tools.pull` names every image it
downloads — its registry, its approximate size and its pinned digest — every pinned asset — its URL, its exact length
and its SHA-256 — and what is already present and skipped, from the pinned catalogue and never from a live registry;
the download runs as a `tools_pull` Engine job, so the answer carries the job's id and its log. `embeddings.set` names
the provider and, for `local`, the Ollama model it pulls if missing — its name, its size and the Ollama registry — or
that it uses an installed one, with the terminal's own consent lines; a model that is installed and verified is not
pulled again, so "nothing is downloaded" is true. `engine.install` names the platform mechanism, the task name or unit
file, the exact command, the environment names the entry keeps (never their values) and the GUI shortcut when asked
(and that macOS creates none). `engine.uninstall` names the entry it removes, the GUI shortcut, the notification-area
icon closing, and the stop. Neither of
them waits for the Engine to stop: the entry is installed or removed whole first, and the stop is written without
waiting — `engine.install` hands the restart to the helper `engine.restart` uses, which starts the entry the install
just registered rather than an unsupervised Engine — so the answer reaches the browser before the Engine that
serves it stops. `mcp.register` names the
client program, the configuration file it writes into — a path where the program knows one, because registering edits
another program's file — and that a bearer token is created and written there; `mcp.revoke` names which token stops
working. **No secret appears in a preview, a commit answer, a job result or a log**: the previews are built with the
`<token>` placeholder, the registration's answer drops the token, and the `generic` client — whose whole point is
showing the token once — is refused, because the GUI may not show it. [api.md](api.md#the-operations) has the
contract.

**The repository's code and runtime** ([ADR 0019](adr/0019-full-control-from-the-gui.md) §2.1 and §2.2, part 6b) are
here too. Seven of them are `offmachine` — `context.set`, `context.remove`, `context.check`, `runtime.add`,
`runtime.remove`, `runtime.exposure` and `bench.run` — because each starts the repository's own code in the sandbox or
configures what is read from it; four are `routine` — `runtime.pull`, `schedule.run_all`, `maintenance.recover` and
`maintenance.verify_backup` — because each is bounded work the program already lets the bearer token start. The
`offmachine` ones are human-only in the terminal, and the GUI's confirmation plus the GUI password replaces that gate
for the GUI path only; the terminal keeps its gate. Each family runs the function the command runs after its own
confirmation — `cli.save_runtime_context`, `cli.remove_runtime_context`, `cli.check_runtime_context`,
`runtime_signals.add_source`, `runtime_signals.remove_source`, `runtime_signals.set_exposure`,
`cli.measure_benchmarks`, `runtime_signals.pull_project_sources`, `cli.run_all_schedules_now`, `cli.run_recovery` and
`cli.verify_backup_document` — so the effect is the terminal's. Each preview names exactly what the confirmation must
name. `context.set` names the project and every field before -> after — the mode, the image with its local ID (every
image of a compose file's started set), the start argv, the working directory, the port, the readiness probe, the
environment's **names** (each compose service's own) and the caps — and says that `context check` and the UI flows run
this command in the sandbox; its answer is the `context show` document with every environment value replaced by `***`,
because the GUI never shows a value. `context.remove` names the declaration removed and what stops running with it.
`context.check` names the sandbox image with its pinned ID, the argv, the internal network with no host address, the
limits and the start timeout, and runs as a `context_check` Engine job, so the answer carries the job's id and its log.
`runtime.add` names the source kind and its target, and for a `command:` source the exact argv that runs on this
computer at every pull, flagged `runs_on_host`; `runtime.remove` names the source removed; `runtime.exposure` names the
exposure before -> after and the backends that would receive scrubbed templates, before and after. `bench.run` names
each benchmark with the argv the measurement runs, the image, the limits and the time it may take, and runs as a
`bench_run` Engine job. The Routine four name the sources a pull reads, every enabled schedule and its cron, every step
of the recovery pass, and the backup a verification names — the newest in the data directory's backups folder when none
is named, and never a symlink or a file outside it. [api.md](api.md#the-operations) has the contract.

**The off-machine sends and the credentials** ([ADR 0019](adr/0019-full-control-from-the-gui.md) §2.1 and §2.4, part
6c) are here too, and every one of them is `offmachine`: `report.upload`, `advisories.export`,
`notify.webhook_set`, `notify.webhook_remove` and `engine.rotate_token`. Those commands are human-only in the terminal
— an interactive terminal plus a typed confirmation — and the GUI's confirmation plus the GUI password replaces that
gate for the GUI path only; the terminal keeps its gate. Each family runs the function the command runs after its own
confirmation, so the effect is the terminal's: `sarif.upload_sarif` with the pre-flight `sarif.upload_plan`
recomputes, `advisories.export_document`, `notifications.write_webhook` and `notifications.remove_webhook_document`,
and `engine.api.rotate_token`. Each preview names exactly what the confirmation must name, and each item carries the
fields the dialog renders besides the text. `report.upload` names the destination (GitHub code scanning), the GitHub
repository and its visibility when `gh` names it, the ref and the commit, the number of results and rules in the SARIF
document, the files it names (the count and the first five paths), and the credential by name — the `gh` CLI's login,
never its token. `advisories.export` names the repository the issues are opened in, its visibility, each issue's title
and its labels (`agimaestro`, `advisory` and the severity), and the advisories that already have an issue and are
skipped. `notify.webhook_set` names the webhook by its scheme and host only, the events that leave the machine and the
fields of each POST — never the address's path or its query, which are written to `secrets.toml`. There is no signing
secret: the terminal's `notify webhook set` takes none, so the GUI adds none. `notify.webhook_remove` names the host
that stops receiving events. `engine.rotate_token` names the token replaced, the file the new one is written to, the
clients that use it and that this GUI session uses a cookie and is unaffected — and the new token is never returned.
`GET /api/v1/notifications/webhook` answers whether the channel is configured, by its origin and its format only. A
family whose payload carries a secret is never proposed as a card, because a card stores its payload.
[api.md](api.md#the-operations) has the contract.

**`discover-projects` is a read** ([ADR 0019](adr/0019-full-control-from-the-gui.md) §2.6). `GET
/ui/api/projects/discover` answers the list `agimaestro discover-projects` prints — the Antigravity projects found in
the program's own configuration — with each item marked `registered` against the registered projects by resolved path
and `project_key` naming the one that covers it. It needs the GUI session and nothing else, and it is never under
`/api/v1`. The Projects screen's "Discover projects" action lists it and, for an unregistered item, opens the existing
`project.register` operation pre-filled with the item's path: discovery decides nothing, and the registration keeps its
own preview, password and checks.

**The folder picker.** A browser cannot open a folder dialog, so the register form asks the Engine for the
operating system's own window. `POST /ui/api/folders/pick` with `{"start", "title"}` opens it on the Engine's machine —
a child process, never a window inside the Engine — and answers `{"status": "PICKED", "path"}`, `{"status":
"CANCELLED"}`, or `{"status": "UNAVAILABLE", "reason"}`, where `reason` is `NO_DISPLAY` (no display on the machine),
`NO_DIALOG` (no tkinter and none of the platform's tools), `TIMEOUT` (five minutes, then the window is closed) or
`FAILED`. A second request while the window is open is `409 {"error": "busy"}`. The form never blocks on it: the
request waits in its own thread and the rest of the GUI keeps answering, and the child is closed when the Engine stops.

When the answer is `UNAVAILABLE`, the form shows its own picker from `GET /ui/api/folders?path=<p>` — the folders of
one directory, sorted by name ignoring case, at most 500, hidden ones left out, each with `repo` true when it has a
`.git` entry, plus `parent`, the drives (`roots`) and the user's `home` — and it asks `GET
/ui/api/folders/describe?path=<p>` while the owner types: whether the path exists, whether it is a folder and a Git
repository, its `repo_root` and `branch`, the `suggested_key` `register` would use (made unique against the registered
projects) and the `registered_as` project, if the folder already is one. Neither read is ever a `400` for a path that
does not exist: `exists: false` is what a half-typed path looks like.

**A "pending approval" badge reads the state, never the content.** `GET /api/v1/projects` already carries each
project's `repo_rubric` and `repo_suppressions` state (`absent`, `pending`, `changed` or `approved`) with the command
that approves it, which is all a badge needs. The repository's content is not part of that document: it travels in the
`rubrics.approve` and `suppressions.approve` previews, where the owner confirms it.

## The advisor's permission modes and its cards

The panel's advisor reads today; in an acting mode it also runs commands and edits files, as far as the owner allows
([ADR 0019](adr/0019-full-control-from-the-gui.md) §3, [ADR 0020](adr/0020-waiting-cards-and-report-publishing.md)
§1-§5).

**The modes.** `[advisor] permission_mode` is one of `read` (the default), `manual`, `auto` and `full`, and it is a
Critical setting: `config.set` writes it, with the GUI password, like every other setting. The modes offered are the
ones the advisor's installed CLI lists for its own `--permission-mode` flag, so a mode the CLI does not know is never
offered and never run:

| Mode | The advisor may | A card for |
|---|---|---|
| `read` (default) | read files and use the program's read tools | nothing: it cannot act |
| `manual` | run commands and edit files in the workspace | every command and every file change |
| `auto` | everything in the workspace | the locked actions of ADR 0020 §2 only |
| `full` | everything | nothing |

`auto_edits` is gone (ADR 0020 §1): a configuration that still names it is read as `auto`, and the Settings screen says
so once (`migrated_from` in the advisor block). In Manual and Auto the CLI runs in its own default permission mode with
the program's permission tool, so the CLI asks about every action it would ask about and the program's rule decides;
Full runs without the tool and without cards, as before.

| Backend | Modes offered |
|---|---|
| `claude` | all four, as far as the installed CLI lists them: `manual` and `auto` both pass the CLI's default permission mode (`default`, or `manual` on a CLI that lists that name instead), `full` is `bypassPermissions` |
| `codex` | `read` and `full` only: it has no permission tool, and `full` is its `danger-full-access` sandbox |
| every other backend | `read` alone |

`GET /api/v1/settings` carries the advisor's block beside its keys: `permission_mode`, `workspace`,
`permission_modes_offered`, `card_expiry`, `card_expiry_choices`, `migrated_from` and the catalog key of each acting
mode's warning, so the Settings screen says what an acting mode gives away in the owner's language. A mode the CLI
does not list is refused at the preview, and a turn in one is `409 permission_mode_unsupported`.

**The locked actions.** In Auto the program's own rule decides what asks, not the CLI's automatic mode. A card is
raised for the program's own settings and data (a write inside the data directory or the configuration directory, the
password's hash file and the Engine's token, a command that runs `agimaestro config`, `schedule`, `project-settings`,
`apply-policy`, `advisor`, `engine`, `gui`, `mcp`, `notify`, `register`, `init` or `setup`, and a command that touches
`AGI_MAESTRO_ROLE` or `AGI_MAESTRO_HOME`); for anything outside the workspace folders (a file written outside them, a
command whose working directory or named paths are outside them); for the computer's own settings and software
(scheduled tasks and services, the registry and the environment, system package managers and global installs, the
firewall and user accounts); and for git history that cannot be recovered (`push --force`/`-f`/`--force-with-lease`,
`push --delete`, `push :<ref>`, `branch -D`, `reset --hard`, `filter-branch`/`filter-repo`, `reflog expire`,
`gc --prune=now`, and a deleted tag that is pushed). A file change is decided on its exact path, so the rule is exact;
a command is decided on its text, so a command can reach a locked target indirectly, through a script it runs. Auto is
a convenience, not a lock: Manual is the mode that guarantees a card for everything, and Read stays the default. The
Settings screen says this next to Auto. A relative path lands in the advisor's own scratch folder
(`<home>/advisor/turns/<turn_id>`), which is not locked; climbing out of it into the data directory is. A one-letter
switch such as `cmd /c` is an option, not a path, and a word the rule cannot resolve (`$env:`, `%APPDATA%`, `$HOME`)
is locked.

**The workspace.** `[advisor] workspace` is the list of folders the advisor may work in, in every mode but Read. Each
one is an absolute path that exists, and never the data directory, a folder inside it or a folder that contains it,
the configuration directory (the same three ways), a filesystem root or the home folder itself; symlinks are resolved
first, so a link to the data directory is the data directory. It is empty by default, so an acting mode needs the owner
to name its folders first: a turn in one with no usable folder is `409 workspace_required`, and the message names the
setting. The CLI runs in a fresh working directory of its own (`<home>/advisor/turns/<turn_id>`, created when the turn
starts and removed when it ends, on failure too) and gets the listed folders as its only extra directories, so a
repository's own settings, hooks, plugins and instruction files are never loaded: `--setting-sources user`,
`--strict-mcp-config` with the AGI Maestro server alone, and `CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD` off in the
turn's environment. `--bare` cannot be used, because it never reads the owner's OAuth login. A fresh folder per turn
means nothing a turn writes — a `CLAUDE.md` the CLI would load from its own working directory — carries into the next
one.

**A mode that acts needs a folder, and the owner cannot save one without the other.** The server is the source of
truth: a `config.set` of `advisor.permission_mode` to `manual`, `auto` or `full` is refused at the preview when the
workspace the same write would leave is empty or names a folder the advisor may not work in, and so is a `config.set`
of `advisor.workspace` that empties the list while an acting mode is set, and a `config.reset` of the workspace
(`advisor.permission_mode: the 'auto' permission mode needs `[advisor] workspace`: ...`). The terminal's own writer
refuses the same table, so `advisor set` and `setup` cannot leave the file in that state either. A configuration that
is already in it still loads and still answers `GET /api/v1/settings`, and a write that names neither key still goes
through, so the owner can fix it from the GUI. The Settings screen keeps the mode and the folders in one card: an
acting mode with no folder disables the mode's save button, says why, and offers the folder field, so the owner adds a
folder and saves the mode in one flow (the folder is written first, then the mode; each is a Critical write and asks for the GUI
password). The panel shows the same thing before the
owner types anything — `GET /ui/api/advisor/state` carries the folders and `workspace_refused`, the listed folders
the rule refuses, so the "invalid folder" notice is shown on open and not only after a refused send — and a send
refused with `409 workspace_required` becomes the same localized notice with the folder field, a one-click
suggestion of the project's repository when the panel has a project context, and "Switch to Read"
(`advisor.permission_mode=read`). The notice clears itself on the next state poll once the folders are fine.

**Starting an acting turn.** `POST /ui/api/advisor/conversations/<id>/turns` needs the elevation window or the GUI
password in every mode but Read, because in Auto and Full the turn acts without a card: without either it is `401
password_required`, with the same `password` field as the operations, and nothing is started. A correct password opens
the window, exactly as a Critical operation's commit does.

**The cards.** In Manual and Auto the CLI runs with the program's own permission tool
(`--permission-prompt-tool mcp__agi-maestro__agimaestro_permission_prompt`), which only the CLI calls: it is on the
CLI's `--disallowedTools` in every mode, Read and Full included, so the model can never call it to plant or answer a
card, and it is in no other MCP client's tool list. The tool records the request — the turn, the tool the CLI wants,
the exact command or the file and the change, a nonce, and, in Auto, the locked class the rule matched — and waits the
**short wait** of two minutes. The panel shows it as a card naming the turn it belongs to, and the owner allows it
once, allows it for the rest of this turn, or denies it. Answering needs the elevation window or the password. A card
is answered once: a second answer, a replay or a wrong nonce is `409`.

**A card does not stop the advisor.** When the short wait passes without an answer, the tool answers the CLI with a
denial that says the action was sent to the owner and has not run, so the advisor goes on with the rest of the task and
lists the action in its final answer. The card stays **waiting**. The wait does not count against the turn's time: the
turn's deadline grows by every short wait, and after ten cards in one turn a new card answers the CLI at once and waits
for the owner without a short wait.

**A waiting card after its turn ended.** The card keeps the turn, the conversation, the exact tool and input, and a
nonce. Allowing it starts a **continuation turn** in the same conversation, in the conversation's mode, recorded with
the card (`continuation_of`) and needing no new password: the card's answer already needed the window or the password.
Its prompt names the approved action exactly and tells the advisor to check that the situation is still the one it
asked about, then to do exactly that action or say why it did not; the permission tool allows that one matching request
(the same tool and the same input) once, without a new card, and consumes the approval — the allow is gated on the
consumption, so a second identical call raises a card instead of reusing it. If the conversation already has a turn
running, the continuation turn starts after it. A card whose short wait ended while its turn still runs is the same
case: the tool answered the CLI with the denial of §3 and stopped polling, so an allow given afterwards starts a
continuation turn too. A conversation whose mode is Read starts none, because a Read turn has no tool to run the
approved action with: the answer is refused `409 continuation_refused` and the card is **left waiting**, so the owner
switches the mode and answers the same card again instead of approving an action nothing can run. The panel says so in
a warning toast. Denying a waiting card of an ended turn records the answer and starts nothing. The panel shows such a
card with allow-once and deny only, and shows a continuation turn as one.

**How long a card waits.** `[advisor] card_expiry` is `10m`, `1h`, `24h` or `never`, and it is a Critical setting
written through `config.set`. The default is `never`: a card waits until the owner answers it. When the time passes the
card closes `expired` (`410`), and its action never runs. An Engine restart no longer denies waiting cards: the CLI
process of a running turn ends with the Engine, so its cards become cards of an ended turn, and the owner may still
answer them. Stopping a turn by the owner still denies its cards, because stopping is the owner's answer. A waiting
card is an alert (`permission_waiting`, whose remedy is the card itself) and it is recorded as a notification once, so
a webhook the owner set carries it off the machine. Every request and its answer is recorded with the turn and in the
audit log, and the panel's stream carries a `permission_request` event when a card appears and a `permission_answer`
event when it closes, so the card shows and closes live.

**A locked card in Auto.** A locked action always raises a card, whatever the owner allowed earlier in the turn:
"allow for the rest of this turn" never covers a locked action, or one allow would unlock every later locked action
of the turn. The card therefore offers allow-once and deny only, and the server refuses `allow_turn` on it with
`400`. The card shows the locked class the rule matched, live and after a reload.

**What no mode changes.** The advisor's token never reaches a GUI decision or operation route: a decision stays the
owner's, proposed as a card, and repository text stays untrusted. But in any mode but Read the advisor runs commands as
the owner, and a command can do what the owner can — unset `AGI_MAESTRO_ROLE`, edit `config.toml`, the database or the
password's hash file. From the first allowed command the program's own guards bind the advisor only as far as the
owner's cards do, and in Auto and Full there are no cards for what the rule does not lock or for anything, so a
repository text that steers the advisor can make it act. The Settings screen says this next to each acting mode, and
Read stays the default. [api.md](api.md#the-guis-routes) has the contract.
