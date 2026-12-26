# ADR 0015: The Engine (background service, job queue, scheduler, local API)

Status: accepted (2026-12-07)

## Context

Phase 6 of the roadmap is the Engine. The roadmap describes it as "a user-level background service with a job queue
and scheduler, a local HTTP API, notifications, retention; autostart on Windows, Linux and macOS". Its gate is
"Jobs survive a reboot and resume on their own, on every platform".

### Background work today

Background work is started in several unrelated ways (inventory of 2026-12-07):

| Work | How it starts | How a lost run is noticed |
|---|---|---|
| A chat-started audit (`agimaestro_audit_now`) | `audit_launcher` spawns `audit-now` detached. On Windows it breaks away from the client's job object, and if that is not allowed it starts the process through WMI and `_launch`. | A pid and start time in `locks/audit-now-<key>.json`. `get_status` reports a lost process read-only; recovery waits until the next audit starts. |
| A delivery (`deliver`) | `auto_delivery` spawns `deliver --exec`. | `execution_runs.delivery_json` holds a pid. A lost delivery is requeued only when an audit starts or when `recover` runs. |
| Verification | The `verifier-worker` loop, or the loop inside `scheduled-audit`. | Lease columns on `verification_dispatch_queue`. A quota-parked job waits until a later worker or weekly run picks it up. |
| The weekly job | A Windows scheduled task (`\AGIMaestro\Weekly`). Linux and macOS get only a printed crontab line. | Task Scheduler options. |
| The model measurement started by `setup` | Spawned detached. | A lock file. |
| `execute-approved` | Runs in the foreground. | Stale after 6 hours of inactivity. |

The gaps:

- **Scheduling:** `projects.schedule_cron` is stored, but nothing reads it.
- **Interfaces:** there is no HTTP listener.
- **Notifications:** none, except `notification_outbox`, which MCP `get_status` shows for model events.
- **Retention:** among persisted data, nothing is pruned except discovery snapshots (and expired launch files and
  `NOT_OFFERED` eligibility rows). Reports, logs, backups, quarantine bundles, test images and event tables grow
  without limit.

### Work earlier ADRs left to the Engine

- **ADR 0005:** retention limits, applied by the service on a schedule.
- **ADR 0010:** autostart (a Task Scheduler entry, a systemd user unit, a launchd agent) and desktop notifications
  in the platform layer.
- **ADR 0011 §8:** a per-run budget for each quota pool. Budget reservation for scarce models also waits here.
- **ADR 0013:** the scheduled jobs the user sets up, each followed by the advisor's short report.
- **`docs/runtime-signals.md`:** scheduled pulls of the application's logs.
- **`model_withdrawal.py`:** state that a long-lived process must keep.

### Owner decisions, 2026-12-07

1. **The Engine is always on.** It starts at login. The CLI and MCP start it on demand when it is not running.
2. **Every job runs in its own child process.** A crashing or hanging job never takes the Engine down.
3. **The local HTTP API reads and starts jobs.** Human-only decisions (APPLY, approval, routing approval and the
   other TTY-only commands) are never exposed over HTTP. The GUI phase designs its own human-presence check for them.
4. **Notifications go to the desktop and, optionally, to a webhook.**
5. **An execution interrupted by a reboot** is rolled back to the current finding's checkpoint and continues from that
   finding. The original approval covers the rest of the execution only within 24 hours of the interruption. After
   that the execution waits for a new approval, and the user is notified.
6. **Missed schedules run once** when the Engine starts. Several missed occurrences of one schedule are coalesced
   into a single run.
7. **Retention uses the proposed defaults (§7),** and every limit can be configured.
8. **A simple per-job budget** for each quota pool is part of this phase (§8). Reservation for scarce models moves to
   the phase 7 quota dashboard.
9. **macOS:** the gate simulates a restart on a CI macOS runner (§11). A real macOS reboot is recorded as pending
   until a Mac is available.

## Decision

### 1. One service per user

- **Commands:**
  - `agimaestro engine run` runs the Engine in the foreground;
  - `engine start` starts it detached;
  - `engine stop` asks it to stop. Running jobs keep their leases and resume at the next start.
  - `engine status [--json]` shows the pid, uptime, version, the API address, the queue and the schedules.
- **One instance per user:** an exclusive lock, `locks/engine.lock`. The running Engine writes `engine.json`
  (pid, process start time, version, API port), readable by the user only.
- **Autostart:** `agimaestro engine install|uninstall` registers it with the platform:
  - Windows: a Task Scheduler entry at logon for the user, with no administrator rights. The action runs
    `pythonw.exe -m agi_maestro --env-file <data dir>\engine-env.json engine run` from the package's import root:
    no `cmd.exe`, so no console window, and the environment the action cannot carry travels in `engine-env.json`,
    which `python -m agi_maestro` applies before the CLI computes its paths;
  - Linux: a systemd user unit with `Restart=on-failure`, `RestartSec=5`, `RestartPreventExitStatus=4`,
    `StartLimitIntervalSec=300`, `StartLimitBurst=5` and `WorkingDirectory` set to the package's import root;
  - macOS: a launchd agent with `RunAtLoad`, `KeepAlive = {"SuccessfulExit": False}`, `ThrottleInterval=30` and the
    same `WorkingDirectory`.
  A clean `engine stop` (exit 0) stays stopped; a crash and an upgrade drain (exit 75) restart. Exit 4 (another
  Engine holds the lock) never restarts: systemd is told so with `RestartPreventExitStatus=4`, and a supervised
  Engine exits 0 on it because launchd has no per-exit-code setting. The start limits and `ThrottleInterval` bound a
  crash on start, which would otherwise restart every `RestartSec` forever.
  `install` and `uninstall` are human-only (a TTY and a typed confirmation; refused under the advisor role), because
  they change the system. `install` replaces the old weekly scheduled task: the weekly job becomes an Engine schedule
  (§4), and the task is removed once the new entry is registered, so a failed install leaves it in place. On Linux
  and macOS the service manager starts the Engine, so `install` stops a running Engine that the manager does not own
  first, waits for the supervised Engine's `engine.json` instead of spawning a second one, and restarts an already
  active unit on a re-install.
- **On-demand start:** `ensure_engine()` starts the Engine detached when it is not running. It is used by every CLI
  or MCP path that enqueues work. The Windows breakaway/WMI code stays only for this single purpose, starting the
  Engine from inside a client's job object. Audits and deliveries are no longer spawned directly.
- **Upgrades:** a running Engine whose code version differs from the installed one finishes its running jobs, takes
  no new ones and restarts itself.

### 2. The job queue

- **The table:** `engine_jobs` (migration 25):
  - `job_id`, `kind`, `project_key`, `payload_json`;
  - `state`, `step`;
  - `priority`, `not_before`;
  - `attempts`, `max_attempts`;
  - `lease_owner`, `lease_expires_at`, `heartbeat_at`, `pid`, `process_start`;
  - `dedupe_key` (unique while a job is active);
  - `parent_job_id`, `schedule_id`, `budget_json`;
  - `result_json`, `error`;
  - the timestamps.
- **States:**
  - `QUEUED`;
  - `RUNNING`;
  - `WAITING`, with `not_before` in the future (a quota park, a retry backoff, a delivery waiting for CI);
  - `SUCCEEDED`, `FAILED`, `CANCELLED`;
  - `NEEDS_ATTENTION`, which waits for the user and gives the reason and the command to run.
- **A park is not a crash:** claiming a due `WAITING` job counts a wake (`wake_count`), not an attempt, so a quota
  park never spends `max_attempts`. `[engine] max_quota_parks` (8 by default, 1-100) bounds the parks; after that the
  job becomes `NEEDS_ATTENTION` instead of parking forever, and `jobs resume` starts the count again.
- **Kinds:**
  - the audit pipeline (`audit`, `verification`, `finalize`);
  - fixes (`execution`, `delivery`);
  - models (`model_measure`, `model_sync`);
  - `advisor_report`;
  - `maintenance` (retention, the tools check, the OSV refresh);
  - `notify` (webhook delivery).
- **Running a job:** the Engine claims a job, takes a lease (renewed by a heartbeat) and runs it as a child process
  (`agimaestro _job <job_id>`). The child records its step as it goes, and the result is written by the child.
- **Concurrency:**
  - `[engine] max_jobs`, default 2;
  - per-kind limits;
  - the existing per-project rule: one active audit per project (`ux_active_audit_per_project`);
  - a new per-project rule: one active execution per project. Migration 25 adds a partial unique index on
    `execution_runs`. The unused `execution_leases` table is dropped.
  - Model slots stay with the dispatcher and the backend guards.
- **Startup and expired leases:** on startup, and periodically, every `RUNNING` job whose lease expired or whose
  process is gone is returned to `QUEUED`, with one attempt counted. Each kind then resumes from its recorded step
  (§3). A job that crashed `max_attempts` times (default 3) becomes `FAILED`, and the user is notified.
- **Existing recovery code:** it becomes the Engine's startup and periodic pass instead of something that runs only
  when the next audit starts. This covers `recover_lost_audit_processes`, `recover_interrupted_deliveries`,
  `recover_stale_verification_leases` and `recover_stale_runs`. `agimaestro recover` stays as the manual command.
  - **The Engine's jobs are exempt.** A run, an execution or a delivery owned by an active Engine job is never marked
    `FAILED` (`AUDIT_PROCESS_LOST`) or `STALE` by these passes, and its worktree is never discarded. That includes the
    6-hour idle rule for executions. The job's lease decides instead.
  - **A cancelled job's run is closed at the cancellation.** A job the user cancelled stops and is never restarted, so
    the run it owned is closed `FAILED` (`AUDIT_JOB_CANCELLED`) at the moment of the cancellation, and its
    verification work is released. The kind's `on_cancelled` hook does it, in one `BEGIN IMMEDIATE` transaction, on
    every path that ends a job `CANCELLED`: the runner after it killed the child's process tree (`_cancel`), the
    runner's reap when the child exited after the cancel request or its own `fail` found the job cancelled, the
    recovery pass for a job whose process is gone, the child itself when its terminal write (`complete`, `fail`,
    `wait`, `needs_attention`) returns a `CANCELLED` row, and `jobs cancel`/`POST /jobs/<id>/cancel` for a job that
    had no child at all. The hook is idempotent: a second call finds the run `FAILED` and changes nothing.
  - **An execution is closed the same way.** The `execution` kind has an `on_cancelled` hook too: it closes the
    `execution_runs` row the job owns (`FAILED`, reason `EXECUTION_JOB_CANCELLED`), saves the unfinished diff
    under `quarantine/stale-executions` and removes the worktree, so the project's
    `ux_active_execution_per_project` entry is free at once instead of after the 6-hour idle rule. The same
    `db.close_execution_for_job` runs when the handler's own attempt ends the job for good with a failure, and
    `recover_stale_runs` calls it without the idle wait for an execution whose job is `CANCELLED` or `FAILED`.
  - **The hook only closes what the cancelled job owned.** A run another worker still holds is left entirely alone,
    and nothing is recorded for it: a queue item whose unexpired lease names another process is that worker's, and a
    `VerificationWorker` names itself `verifier-worker-<pid>-<hex>`, so the pid in the owner is compared with the pid
    of the child the runner killed (a missing or unparsable owner counts as foreign, and a job with no child at
    cancellation has no own lease). A verification run `RUNNING` with an attached conversation
    (`recover-verification attach-conversation`) is left alone the same way. Every non-terminal queue state is
    failed, `BLOCKED_CONFIGURATION` and `DISPATCH_UNCERTAIN` included; only `COMPLETED` and `FAILED` are kept.
  - **A restore never undoes the close.** A cancelled run that replaced a report gives that report (and its `APPLY`
    decisions) back, exactly as a failed replacing audit does (§3), but only while the report is still `ARCHIVED` with
    the supersede reason, no other run of the project is active and no newer run exists, and in a savepoint: a
    restore that collides with a newer run rolls back to the savepoint, so the cancelled run stays `FAILED`.
    `recover-verification` clears `audit_runs.engine_job_id` when it hands the run to another worker, so an ended
    audit job no longer owns it. The stale pass keeps its behaviour: a run whose job is `CANCELLED` is recovered by
    the idle timeout like any other.
  - These passes keep their behaviour for work that no Engine job owns, such as foreground CLI runs and data from
    before the Engine.
- **Verification:**
  - `verification_dispatch_queue` stays the authoritative lease store for verification.
  - The `verification` job kind wraps one worker pass over that queue.
  - `verifier-worker` claims through the same leases, so the two can never claim the same row.
- **SQLite with a long-lived process:**
  - Connections are short-lived and are never held across a sleep, a model call or a subprocess.
  - Every queue write (claim, heartbeat, state change) runs in `BEGIN IMMEDIATE`.
  - Every connection, read-only ones included, gets `timeout=30`.
  - The maintenance job runs a WAL checkpoint.
  These rules keep ADR 0005's guarantees with several writers: the Engine, its children, the CLI and MCP.
- **What the CLI does:**
  - `audit-now`, `execute-approved` and the other long commands keep running in the foreground by default, as
    today. With `--background` they enqueue and return the job id. `agimaestro jobs list|show|cancel` manage the
    queue.
  - MCP always enqueues: `agimaestro_audit_now` and the delivery that `agimaestro_finalize_execution` queues. Their
    answers and guards (daily limit, replace, force) are unchanged.

### 3. Resuming after an interruption

Each kind declares what its recorded step means after a restart:

- **`audit`:** the run keeps its `run_id` and its snapshot.
  - **What exists today:** the passes keep their candidates in memory, and nothing reaches `candidate_findings`
    until every pass is done.
  - **Saving each pass:** migration 25 adds `audit_primary_passes` (`run_id`, pass, status, model, candidates).
    A pass's row is written as soon as that pass finishes, and migration 54 adds the attestation level and the
    agent conversation the pass's model reported, so a run resumed after all its passes finished has them to read
    (there is no new dispatch to take them from). A row written before migration 54 has NULL in both and behaves as
    before: the run's own columns decide.
  - **Resuming:** `dispatch` gains a resume path for a run left in `PRIMARY_AUDIT_RUNNING`. It dispatches only the
    unfinished passes and publishes everything together, as today.
  - Verification and finalization are already idempotent and lease-based.
- **`execution`:**
  - **A new resume path,** `resume_isolated_execution(exec_id)`:
    - it reuses the `execution_runs` row and its worktree;
    - it rolls the current finding back to its checkpoint;
    - it continues from that finding.

    Findings already committed stay committed.
  - **The approval:** it was consumed when the execution started (`execution_approvals.status = 'CONSUMED'`), and
    a resume does not consume it again.
    - The resume is authorized by the execution's own record for 24 hours from the interruption, measured from the
      job's last heartbeat. This is independent of `execution_approvals.expires_at`. An execution row that cannot be
      read never authorizes a resume: the error is a retryable failure, never an execution with no heartbeat.
    - After 24 hours the job becomes `NEEDS_ATTENTION`, and the user is notified. A new human-only
      `agimaestro approve --exec <exec_id>` authorizes the rest: the same execution, worktree and remaining findings.
    - A crash after the finalize transaction is a resume of the delivery stage, not of the findings: the
      row is already `COMPLETED`/`PARTIAL` with its review branch, so `_resume_session` reports
      `delivery_pending` and `_finish_delivery_after_crash` runs the control-plane tests (or reuses the run
      `tests_json` already holds), removes the worktree and queues the delivery, exactly as the interrupted
      finalize would have.
    - That approval is bound to the execution (`execution_approvals.execution_id`), so it can never start a fresh
      execution, and the terminal approval a fresh start picks never returns it. Every `AUTHORIZED` approval bound to
      the execution is consumed when the resume ends, and also when the job's last attempt fails: nothing will resume
      the execution after that.
    - An approval that is not `AUTHORIZED`, or that has expired, is refused before a job is enqueued for it
      (`execute-approved --background`, the headless `agimaestro_start_execution`): nothing consumes it until the
      job's first attempt, so the refusal happens where the job would otherwise be queued. The foreground and chat
      paths keep `start_isolated_execution`'s own check, which is the transaction that consumes the approval.
  - **A fresh start whose approval cannot be used** (expired, revoked, consumed or unknown) fails the job without a
    retry, and the reason names what to do: renew the approval with `agimaestro approve --project <key>` and start
    again with `agimaestro execute-approved --project <key> --background`. A failed job notifies the user
    (`JOB_FAILED`) and frees the project's `dedupe_key`, so a new start is never blocked by it. The job never rebinds
    itself to another approval and never cancels another job: the queue deduplicates exactly as it does for every
    other kind.
  - **Every write the kind depends on is fenced by the attempt.** The child knows the attempt it was started for, and
    the `exec_id` it records, the lost-`exec_id` recovery and the job's own heartbeat are written with it. An attempt
    whose write is refused stops with `this attempt was superseded` and a non-retry failure, and the queue's own write
    for it is fenced too, so a late attempt never records an execution another attempt is running. The execution's
    heartbeat is refreshed only by an attempt that still holds the job, and a heartbeat that fails is never a reason
    to stop the work. The fresh start writes its `starting_at` stamp before it creates the worktree and consumes the
    approval, so a superseded attempt starts nothing at all, and a superseded attempt never ends the execution: the
    approvals that authorized it stay unspent. The execution's ownership (`execution_runs.engine_job_id`) is written
    by the same transaction that consumes the approval and inserts the row, so the lost-`exec_id` recovery only ever
    matches an execution this job owns, never a foreground, chat or other job's run.
  - **A resume redoes an interrupted repro.** When the repro phase establishes a repro, its pending metadata (path,
    sha256, red runs, writer, reviewer) is written to `finding_executions.repro_pending_json`, with the finding's
    checkpoint from before the repro (`repro_base_checkpoint`). A finding interrupted after that is not resumed on
    top of its repro: the resume rolls it back to the checkpoint from before the repro and the phase runs again, so
    the loop never snapshots a test no one verified and a finding that gives up has no repro to clean up. Only a
    finding whose fix was already committed keeps it: the pending record becomes its E3 evidence (ADR 0014 §3).
    Every rollback of the resume is guarded: the execution's own intact worktree, a checkpoint of this execution and
    finding, and a `HEAD` that is still the commit the checkpoint was taken on (each checkpoint records it), or the
    job waits for the user instead.
  - **A worktree migration 30 closed is discarded.** The migration marks a second active execution of a project
    `STALE` and records its `worktree_path` in the `EXECUTION_LOCK_RECOVERED` event, because a migration never runs
    git. `recover_stale_runs` reads that marker — the event's parsed `reason` and `exec_id`, never a substring — and
    removes the worktree with the same helper it uses for the executions it closes itself. A pass for one project
    only touches that project, and a worktree an execution that is not `STALE` still records is left alone.
- **`delivery`:** today's recovery rules (requeue up to twice) become the job's attempts.
  - `auto_delivery._wait_for_ci` (a 30-minute sleep loop today) becomes a single-poll step. It records its progress
    on the delivery: `ci_started_at`, whether a green result was seen, and the `gh` errors.
  - A delivery waiting for CI is `WAITING` with a `not_before`, and is never a running process.
  - The pull request's own state is read at every poll: a merge by hand ends the delivery `MERGED` with the
    same local clean-up as the program's own merge, and a pull request the user closed without merging ends it
    `PR_CLOSED` (`DELIVERY_PR_CLOSED`, a warning notification), so polling stops and the owner is never told
    that a closed pull request "is open".
- **`model_measure`:** an interrupted suite runs again from its start. Suites that finished are kept.
- **Other kinds** are short and idempotent; they run again.

### 4. The scheduler

- **The table:** `engine_schedules`: `schedule_id`, `kind`, `project_key`, `cron`, `enabled`, `catch_up`,
  `last_run_at`, `next_run_at`. Cron is the standard five-field form, in local time, parsed by the program with no new
  dependency.
- **Project audits:** `projects.schedule_cron` becomes the project's audit schedule, and is finally read. The default
  stays Monday 04:00, and the schedule can be disabled for each project.
- **Global schedules:**
  - `model_sync` weekly (the old weekly job's first two steps);
  - `maintenance` daily.
- **After a scheduled audit:** when an advisor is set, the scheduled audit is followed by an `advisor_report` job
  (ADR 0013).
- **Unchanged code:** a scheduled audit of a repository whose `HEAD` and working tree are those of the last finished
  audit ends `SKIPPED_NO_CHANGES`, whether or not a report waits for review; `schedule run-now` is the user asking
  now, so it audits anyway.
- **A waiting report:** when the code changed and a report waits for review, the scheduled audit replaces it (the
  report is archived and its open findings are matched again) — unless the user is acting on it, with a running fix
  or a fix approval still in force, and then the run ends `SKIPPED_AWAITING_REVIEW`, which is a success.
- **One audit job per project:** an audit schedule's job carries `dedupe_key = "audit:<project_key>"`, the key a
  terminal, chat or GUI request uses, so a project's audit is one job however it was asked for. Every other kind
  keeps `dedupe_key = "schedule:<schedule_id>"`.
- **Missed occurrences:** an occurrence missed while the computer was off runs once when the Engine starts, when
  `catch_up` is on (the default). Several missed occurrences are coalesced into one run, and an audit of unchanged
  code is still skipped as `NO_CHANGES`.
- **Commands:** `agimaestro schedule list|set|enable|disable|run-now` replaces the Windows-only
  `schedule install`.

### 5. The local HTTP API

- **Server:** the Python standard library HTTP server. It binds to `127.0.0.1` only, on a port chosen at start and
  written to `engine.json`.
- **Authentication:** a bearer token, kept in `engine-token`, a file in the data directory readable by the user
  only.
  - The token starts with `agm_engine_`, and `redaction.py` scrubs that prefix.
  - It is stored in plain text: a local client must present it, just as an MCP client's configuration holds its own
    token. Only the user's account can read the file.
  - It is compared with `hmac.compare_digest`.
  - It is accepted only in the `Authorization` header, never in the query string, SSE included. The GUI streams with
    `fetch`, not `EventSource`.
  - `agimaestro engine rotate-token` is human-only (a TTY; refused under the advisor role).
- **Hardening:**
  - requests whose `Host` is not `127.0.0.1:<port>` or `localhost:<port>` are refused (DNS rebinding);
  - any `Origin` is refused, and there are no CORS headers;
  - a POST must be `Content-Type: application/json`;
  - every answer carries `Cache-Control: no-store`;
  - bodies are limited in size.
- **Endpoints** (`/api/v1`):
  - read: status, projects, runs, findings, reports, jobs, schedules, notifications, agents, models;
  - jobs: start an audit under exactly the MCP guards (the daily limit, `replace_pending_report`, `force`); cancel
    a job. Other kinds, a model measurement included, are not started over HTTP in this phase;
  - `/api/v1/events`: a server-sent event stream of job progress and notifications.
- **Never over HTTP:**
  - APPLY and decision saving;
  - approval;
  - routing approval and policy changes;
  - project settings;
  - MCP registration;
  - rubric and suppression approval;
  - `tools pull`;
  - `engine install`;
  - token rotation;
  - the webhook secret.

  They stay on the TTY until the GUI phase designs its own human-presence check.
- **Repository text is untrusted** here as in MCP. The API returns it as data and never interprets it.

### 6. Notifications

- **Events:**
  - a report is ready for review;
  - a pull request was opened, merged or failed;
  - a job failed or needs attention (with the reason and the command);
  - work is parked for quota until a given time;
  - a pinned tool image is missing;
  - a budget was exhausted;
  - the routing table changed, and the other existing model notices.

  Each event is a row of `notification_outbox` (extended with a severity, the channel states and the attempts).
  MCP and the API keep showing them.
- **The desktop channel**, through the platform layer:
  - Windows: a toast through the Windows Runtime, called from PowerShell, with no new dependency;
  - Linux: `notify-send` when it is present;
  - macOS: `osascript`.

  A missing desktop facility is recorded and is never an error.
- **The webhook channel** is optional. It sends a POST with a JSON body, in one of three formats: `generic`,
  `ntfy` or `discord`.
  - **This amends ADR 0007 §6.** That section says the program "never asks for, stores or logs API keys". The
    webhook address is a narrow exception: the user gives it on purpose, and it reaches only the notification
    service the user chose. Model providers' keys stay outside the program, as before.
  - **The address is a secret.**
    - It is kept in `secrets.toml` in the configuration directory, readable by the user only, and never in
      `config.toml`.
    - It is set only with `agimaestro notify webhook set` (human-only: a TTY and a typed confirmation; refused under
      the advisor role).
    - Output shows it masked. MCP and the API can neither read it nor change it.
    - `redaction.py` gains the webhook URL patterns (Discord and Slack webhook paths, URLs that carry a token), and
      the raw address is never written to a job error, an event or a log.
  - **Transport:**
    - only `https://` addresses;
    - no redirects are followed;
    - an address that resolves to a loopback or link-local address is refused.
  - **The body never carries code, finding evidence or secrets.** It carries the project, the event, ids, the
    severity and a link (the report path or the pull request URL).
  - Delivery is a `notify` job with retries and backoff.
- **Settings:** `[notifications]` turns each event and each channel on or off. `agimaestro notify test` sends a test
  notification.

### 7. Retention

The defaults, each configurable in `[retention]`:

| What | Kept |
|---|---|
| Reports | the newest 20 per project |
| Logs (`logs/**`, JSONL events) | 30 days |
| `audit_events`, `model_dispatches`, `advisor_turns`, delivered notifications, finished `engine_jobs`, the advisor turns' revoked or expired `mcp_clients`, settled `advisor_permission_requests`, `advisor_turn_context`, `embedding_remote_usage`, `model_list_changes`, `model_reviews` (newest 20 kept) | 180 days. `audit_quality_metrics` and `model_benchmark_runs`, which routing reads, are kept |
| Database backups | the newest 10 |
| Quarantine bundles, and the file snapshots of an execution that is not active | 30 days |
| Test dependency images (`agimaestro-test/*`) unused for | 30 days |
| Discovery snapshots | the newest 20 (unchanged) |

- **Never pruned:**
  - a report with undecided findings, an active execution or an open pull request;
  - the newest backup;
  - anything younger than its limit.
- **How it runs:**
  - The daily `maintenance` job takes a verified backup when the newest one is older than 20 hours (`backup` step;
    a failure is in the result and keeps the `backups` limit out of that run), then applies the limits and records
    what it deleted as an event.
  - The JSONL event log is renamed to `audit-events-<stamp>.jsonl` by UTC month or by size first: written every day,
    it would otherwise never age out. A writer that holds the file open makes the rename fail, and the next pass
    tries again.
  - An execution removes its own checkpoints when it reaches a final state; `QUARANTINED` keeps them, and the
    `checkpoints` category sweeps what a crash left behind.
  - `agimaestro maintenance prune [--dry-run]` runs it by hand.
  - Pinned tool images are never pruned by the program.

### 8. Per-job budget

- **Settings:** `[budget.<kind>]` sets, for each quota pool, `max_requests`, `max_tokens` and `max_cost_usd`. The
  defaults are generous, and a missing value means no limit.
- **What is counted:** migration 29 adds `budget_scope_id`, `quota_pool` and `budget_kind` to `model_dispatches`.
  - An Engine job's scope is its `job_id`. A foreground CLI run gets its own scope id.
  - Advisor turns (`advisor_turns`) count under `[budget.advisor_report]`.
- **Enforcement:** the dispatch path that records dispatches (`dispatch_bridge`) counts the scope's dispatches
  before every dispatch. A dispatch that would cross a limit is not made.
  - The job stops with `BUDGET_EXHAUSTED` (`NEEDS_ATTENTION`), records the pool and the limit, and notifies the
    user.
- **Verification keeps its share** (ADR 0014 §5). `[budget.audit]` bounds the primary passes, and
  `[budget.verification]` bounds verification separately. A primary pass the audit budget refuses stops the
  audit before verification: the job waits for the user (`NEEDS_ATTENTION`) and its resume re-runs only the passes
  that did not finish, so a report never comes from a partial set of passes (the phase 6 gate found the earlier
  rule published one silently).
- **A paused audit is visible as waiting, not running.** While an `audit` job of the project waits for the user (an
  `engine_jobs` row with `dedupe_key = 'audit:<project_key>'` and `state = 'NEEDS_ATTENTION'`, whatever the run's
  status: `VERIFICATION_BLOCKED`, a report a follow-up audit is replacing, ...), `agimaestro_audit_now` and
  `audit-now --background` answer `AUDIT_WAITING_FOR_USER` and the foreground `dispatch` refuses with that reason,
  each with the `job_id` and the commands `agimaestro jobs resume <job_id>` / `agimaestro jobs cancel <job_id>`,
  never "already running". `agimaestro_get_status` carries `engine_job_id` and `engine_job_state` on the project
  row, with the job's reason while it is `NEEDS_ATTENTION`.
- **A verification the budget refused resumes its run.** `[budget.verification]` refusing a dispatch parks the run
  `VERIFICATION_BLOCKED` with a `BLOCKED_CONFIGURATION` queue item (`BUDGET_EXHAUSTED`). The next audit adopts that
  run (`_resumable_verification_run`), and the worker it runs is scoped to it (`audit_run_id`), so raising the limit
  and asking again continues the same run instead of starting a new audit.
- **Out of scope:** budget reservation for scarce models moves to phase 7.

### 9. The platform layer

`osplatform` gains:

- autostart install, uninstall and status (Task Scheduler, a systemd user unit, a launchd agent);
- desktop notification;
- a user-only file mode for `engine.json`, `engine-token` and `secrets.toml`. On Windows this means an ACL limited to
  the user.

Each has a Windows and a POSIX implementation and its own tests (ADR 0010). No other module checks the platform.

### 10. What moves, and what is removed

- **`audit_launcher`:** it enqueues instead of spawning. The audit lock files and the lost-process checks move into
  the Engine's lease handling. The `_launch` relay stays in `osplatform`, as the WMI fallback of `ensure_engine()`.
- **`auto_delivery`:** it enqueues a `delivery` job. The pid fields of `delivery_json` give way to the job row; the
  JSON keeps the delivery's own status.
- **Verification:** `verifier-worker` becomes an Engine job kind. The CLI command stays for debugging and runs a
  single pass.
- **The weekly job:** `weekly_scheduler`'s Windows task is replaced by schedules (§4). The `weekly` command stays as
  "run every enabled schedule now".
- **`model_withdrawal`:** its in-memory handled set becomes a table.

### 10b. Paths and CLI conventions

- **Paths:** `paths.py` owns the new paths, so tests isolate them with `AGI_MAESTRO_HOME` and `AGI_MAESTRO_CONFIG`
  (ADR 0004):
  - `engine.json` and `engine-token` are in the data directory;
  - `secrets.toml` is next to the configuration file (`config_path().parent`).
- **Commands:** every new command has `--json` and the exit codes of ADR 0013 §5:
  - a job in `NEEDS_ATTENTION` is exit 3 (waiting for a human);
  - `BUDGET_EXHAUSTED` is exit 4 (refused by policy);
  - a job that `FAILED` is exit 1.

### 11. The gate

On the gate project:

- **Windows (a real reboot):**
  - A running audit is interrupted during its primary pass.
  - An execution is interrupted during a repair.
  - A delivery is waiting for CI.
  - A scheduled audit falls due while the computer is off.

  After the reboot and the login, with nobody running a command: the audit finishes, the execution rolls back its
  current finding and finishes, the delivery completes, and the missed schedule runs once.
- **Linux:** the same through the systemd user unit, in WSL2 with systemd, using `wsl --shutdown` and a restart.
- **macOS, on a CI runner:** the launchd agent is installed, the Engine is killed with `kill -9` during a job,
  launchd restarts it, and the job resumes. A real macOS reboot is recorded as pending.
- **Notifications:** desktop notifications appear for the report, the pull request and a failure. A webhook test
  delivery reaches an endpoint the owner chooses.
- **Retention and budget:** a retention dry-run and a real prune on the gate home list exactly what the limits allow.
  A budget limit stops a job with `BUDGET_EXHAUSTED`.
- **The HTTP API:** it answers only with the token, refuses a wrong `Host` and any `Origin`, and exposes no
  human-only action.

### 12. Order of the pull requests

1. this ADR and the roadmap;
2. the job queue and the runner: `engine run|start|stop|status`, `ensure_engine`, leases, the startup recovery pass,
   `jobs list|show|cancel`;
3. moving the background kinds onto the queue (audit with per-pass persistence and resume, verification, delivery
   with single-poll CI waiting, measurement), exempting Engine-owned work from the stale passes, and removing the
   direct spawns;
4. the scheduler, project and global schedules, catch-up, and replacing the weekly task;
5. autostart for each platform and `engine install|uninstall`;
6. the HTTP API;
7. notifications: the desktop, the webhook and the secrets file;
8. retention and `maintenance prune`;
9. the per-job budget;
10. execution resume (`resume_isolated_execution`, the pending repro metadata, the 24-hour window,
    `approve --exec`);
11. the gate.

## Consequences

- **Fewer launch paths:** background work has one lifecycle (queue, lease, heartbeat, resume) instead of six. The
  Windows WMI and breakaway paths shrink to starting the Engine.
- **No client to keep open:** a client that kills its children no longer kills an audit. The audit is the Engine's
  job, not the client's child.
- **Persistent change:** installing the Engine is a persistent change to the user's system, so it is human-only and
  reversible with `engine uninstall`.
- **A new listener:** the API is a new local attack surface. It is limited to loopback, a token, `Host` and `Origin`
  checks, and actions that are not human-only.
- **The webhook** sends data off the machine, and only the minimal fields above. Its address is a secret, handled as
  one.
- **The GUI (phase 8)** builds on the API and adds its own human-presence design for approvals.
