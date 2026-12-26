# The local HTTP API

The Engine listens on `127.0.0.1` for a small HTTP API ([ADR 0015](adr/0015-engine.md) §5). It is the surface a
local client — the GUI of phase 8, a script, a dashboard — reads the program's state through, and the only way it
starts work. `/api/v1` never makes a human decision: everything that needs a person stays on the terminal, except the
decisions the GUI carries under `/ui/api/decisions/...` with the GUI password ([ADR 0018](adr/0018-gui.md) §3).

The API is a thread of the Engine process, so it exists exactly while the Engine runs. `agimaestro engine start`
starts the Engine; `agimaestro engine status` prints the address.

## The address

- The listener binds `127.0.0.1` only, on a port chosen at start (port 0), and writes the real port to `engine.json`
  as `api_port`. `agimaestro engine status --json` prints the same value.
- `[engine] api = false` in `config.toml` turns the listener off, and `api_port` is then null. The token file is
  still created at the Engine's start, so `engine rotate-token` works before the API is ever enabled.
- The base path is `/api/v1`. A path that is not listed below is `404`, whatever its shape. The GUI's own routes
  live under `/ui/` and `/ui/api/` (see [The GUI's routes](#the-guis-routes)); they are not part of `/api/v1`.

## Authentication

- **The token.** `engine-token` in the data directory: `agm_engine_` followed by 32 random bytes in URL-safe base64,
  in plain text, readable by the user only. The Engine creates it at its start when it is missing.
- **The header.** `Authorization: Bearer <token>`, compared with `hmac.compare_digest`. A missing or wrong token is
  `401` with `WWW-Authenticate: Bearer`.
- **Never the query string.** A request that names a token in its query string is refused with `401`, the event
  stream included: the GUI streams with `fetch`, not `EventSource`, so it can set the header.
- **Rotation.** `agimaestro engine rotate-token` is human-only (an interactive terminal, the typed confirmation
  `rotate token`, refused under the advisor role). It writes a new token and prints it once. The running Engine reads
  the token file again on every request, so the old token stops working at once and nothing restarts.
- **Redaction.** `redaction.py` scrubs the `agm_engine_` prefix, so a token that reaches a log, an event or an error
  message is replaced with `<REDACTED>`. The token is never logged, and neither is any header.
- **The GUI session.** A valid GUI session cookie (`agm_session`, `HttpOnly`, `SameSite=Strict`, `Path=/`) also
  authenticates every `GET` read below and the event stream, instead of the bearer token. It never authenticates the
  two `POST` actions, and the bearer token never creates a session. The cookie, its life and the password behind it
  are in [gui.md](gui.md).

## Hardening

Every request is checked in this order:

| Check | Answer |
|---|---|
| The request target is origin-form: a path starting with a single `/` (no `http://host/...`, no `//host/...`) | `400` otherwise |
| Exactly one `Host` header | `400` otherwise |
| The `Host` header is `127.0.0.1:<port>` or `localhost:<port>` (DNS rebinding) | `421` otherwise |
| No `Origin` header at all, except the exact same-origin value on a cookie-authenticated request, and no CORS headers in any answer | `403` for any other `Origin` |
| The method is `GET` or `POST`, whatever the verb (`TRACE`, `CONNECT`, a custom one) | `405` for anything else |
| The bearer token | `401` without it |
| A `POST` is `Content-Type: application/json` | `415` otherwise |
| The body is at most 64 KB | `413` otherwise |

The token comes before the body: an unauthenticated client never makes the Engine read a byte of it. One deadline of
10 s covers the request line, the headers and the body, so a client that trickles bytes cannot hold a connection.

**The amended `Origin` rule** ([ADR 0018](adr/0018-gui.md) §1). A request authenticated by the bearer token keeps the
old rule: any `Origin` is `403`. A request authenticated by a GUI session cookie may carry `Origin` exactly
`http://127.0.0.1:<port>` or `http://localhost:<port>`; any other value, `null` included, is `403`. A
cookie-authenticated request that is not a `GET` also needs `X-AGI-Maestro: 1`, and the two `POST` actions of
`/api/v1` stay bearer-only, so a session never reaches them.

At most 16 connections are served at once — event streams count toward that cap — and the 17th is answered `503` and
closed.

Every response carries `Cache-Control: no-store` and `X-Content-Type-Options: nosniff`, and is JSON except the
review report, which is `text/markdown; charset=utf-8`. The connection is closed after each response, and a malformed
request line gets the same JSON as any other refusal, never the standard library's HTML page.

Each request is one line in the Engine log (`logs/engine/engine-<date>.log`): the method, the path without the
query, the status and the duration. Nothing else is written, so no token and no header can leak into it.

## The endpoints

### Reads

| Endpoint | Answer |
|---|---|
| `GET /api/v1/status` | What the MCP tool `agimaestro_get_status` answers — the projects with their latest run, the recent events, the quality metrics, the verification queue and the model summary (which carries the notices) — plus `engine`: the Engine's own `running`, `pid`, `version`, `started_at`, `uptime_seconds`, `api_port`, `counts` (one entry per job state), `running_jobs`, `autostart` and `maintenance_runs`. `autostart` is what `agimaestro engine status` reports about the platform's entry: `platform` (the mechanism, `windows`, `macos` or `linux`), `supported`, `installed`, `other_installation` (true when the computer's one login entry starts another installation's data directory, ADR 0026 §1), `enabled`, the platform's own `state`/`active`/`loaded` and the last result where the platform has one (`last_result`, `last_run`, `next_run`). It never carries a filesystem path or a command line, so the builder's `entry`, `task`, `env_file`, `unit`, `linger` and `reason` are left out; the probe runs a platform tool in its own thread, so the answer is cached for 60 seconds inside the API object, and an `engine.install` or `engine.uninstall` commit drops it so the next read probes the entry the operation changed; a read waits for a running probe at most 2 seconds, then answers with the previous result, or `{"checking": true}` before the first one. `maintenance_runs` is the latest `maintenance` jobs, at most 10, newest first, each with `job_id`, `state`, `started_at`, `finished_at` and the `counts` its result carries (`{}` while it has none); an empty list when no maintenance job has run. It also carries `embeddings`: the stored embedding provider choice, what matching uses and the notice that names `agimaestro embeddings set` (ADR 0016 §4). The notices are read without marking them delivered, so the chat still sees them as new |
| `GET /api/v1/projects` | The project rows `agimaestro_get_status` returns, with their health, their latest run, their latest delivery, their rubric and suppression state, `lost_process`, and the latest run's `engine_job_id`/`engine_job_state` (with the job's reason while it is `NEEDS_ATTENTION`); plus `count` |
| `GET /api/v1/projects/<key>/settings` | The project's settings, as `agimaestro project-settings show` prints them and the MCP tool `agimaestro_project_settings` returns: the approval mode, the delivery mode, the test command and its timeout, the test isolation and image, the reserve-model allowance, the fix mode, the project's default audit profile and the runtime exposure. An unknown project is `404`. Changing them is human-only and has no route |
| `GET /api/v1/runs?project=P&limit=N` | The audit runs, newest first (`limit` 1-200, 50 by default), and `count` |
| `GET /api/v1/runs/<run_id>` | One audit run, as the `audit_runs` row stores it, plus `report_publication`: the `report_publications` row of ADR 0020 §6 (`status` `pending`/`published`/`parked`, `path`, `branch`, `commit_sha`, `job_id`, `error`, `published_at`), or `null` when the run was never queued for publication; and `execution_approval`: non-secret metadata for the latest unconsumed, unexpired `AUTHORIZED` run approval (`approval_id`, `status`, `expires_at`, `approved_finding_ids` — never `approval_token`), or `null` when no active approval exists; and `active_apply_count`: how many findings carry an active `APPLY` decision for the run, counted by `apply_policy.apply_candidates`, the query the authorization preview selects with, so the run page's Authorize button appears exactly when the dialog it opens has findings to show (ADR 0018 §3) |
| `GET /api/v1/findings?run_id=R&limit=N&offset=M` | The MCP tool `agimaestro_list_findings` answer for that run, paged the same way: `count` is the page's size and `next_offset` is null on the last page (`limit` 1-50, 50 by default). A finding a runtime signature maps to also carries `runtime_seen` (the count and the last seen time) and `runtime_watch` (the after-deploy watch), and ranks higher inside its own severity and confidence (ADR 0016 §3). Every finding carries `learned_rank` (the score the project's decision history gives its check and similar-finding group, its basis `project` or `global`, and its sample counts), and the page is ordered by severity, then that score, then confidence, runtime evidence and id (ADR 0016 §5) |
| `GET /api/v1/findings/<id>` | One finding, with everything the GUI's finding page shows: the fields `agimaestro_list_findings` gives it (`runtime_seen`, `runtime_watch` and `learned_rank` included when they exist), plus `evidence_sources` (the tool's hit, the pinned repro and the benchmark measurement, each as the stored object), `file_pointer` (the file, the symbol, the line range and the blob hash), `decisions` (oldest first, each with its time, its actor, the actor's kind — `terminal`, `chat`, `advisor`, `policy` or `unknown` — its `channel` — `terminal`, `chat`, `advisor`, `gui` or `policy`, and null for a row recorded before channels existed — and its note), `merges` (`into`, `method` and every source the merge joined), `repairs` (oldest first, with the attempts each record kept and the review that judged them) and `rechecks` (the tool, benchmark and UI rechecks those attempts recorded, with their result, oldest first). Every list is ordered oldest first. A finding merged into another still opens, and so does a candidate finding that was never promoted (with the extras empty); a candidate an advisory cap dropped does not, since it keeps its verdict as its status and is not a finding of the project. An unknown id is `404`. Repository and model text is returned as data, and the extras' free text is scrubbed with the program's redaction |
| `GET /api/v1/reports/<run_id>` | The review report, as `text/markdown; charset=utf-8` |
| `GET /api/v1/reports/<run_id>/sarif?include_advisories=1` | The run's SARIF 2.1.0 document, the same one the MCP tool `agimaestro_export_report` and `agimaestro report export` build (see [sarif.md](sarif.md)); `include_advisories` adds the advisories (E4) as informational results |
| `GET /api/v1/jobs?state=&kind=&project=&limit=` | The queue, newest first, as `agimaestro jobs list` prints it; an unknown `state` is `400` |
| `GET /api/v1/jobs/<job_id>` | One job, as `agimaestro jobs show --json` prints it: the summary, the payload, the result, the command a `NEEDS_ATTENTION` job asks for, `budget` (the usage of each quota pool against its limits, ADR 0015 §8), `steps` (the step the job reached, with its name, the job's state and its start and end; the queue stores one step at a time, so a job that recorded none has an empty list) and `log_tail` (the last 200 lines at most of `logs/engine/job-<job_id>.log`, scrubbed with the program's redaction, so a token that reached a log line is `<REDACTED>`). An unknown job is `404` |
| `GET /api/v1/schedules` | The schedules `agimaestro_schedule_status` returns, and `count` |
| `GET /api/v1/notifications` | The recent notification outbox rows with their channel states, and `count` (see below). A read never marks one delivered, and the webhook's address is never part of the answer |
| `GET /api/v1/notifications/webhook` | Whether the webhook channel is configured: `{"webhook": bool, "origin": "https://host" or null, "format": "generic"\|"ntfy"\|"discord" or null}`, and nothing else. `origin` is the scheme and the host only — never the address's path, its query, a masked address or the secrets file's path (ADR 0019 §2.4). Read-only; setting and removing it are the families `notify.webhook_set` and `notify.webhook_remove` |
| `GET /api/v1/agents` | The MCP tool `agimaestro_agents_overview` answer: the latest discovery snapshot and the configured advisor |
| `GET /api/v1/models` | The MCP tool `agimaestro_models_overview` answer: the routing table, its health (with `advisor_reason` per candidate when present), the latest `review` (`model_review.latest`), the catalogue and the measurements |
| `GET /api/v1/usage?period=&by=` | The MCP tool `agimaestro_usage` answer: the usage and quota dashboard of one period (`today`, `7d`, `30d`, `month`) grouped by `project`, `kind`, `pool` or `model` (see below). An unknown `period` or `by` is `400` |
| `GET /api/v1/context?project=P` | The MCP tool `agimaestro_runtime_context` answer, and the same document `agimaestro context show --json` prints (ADR 0017 §1): per project the declared runtime context — the mode, the image and argv or the compose file and service, the port, the readiness settings, the environment, the caps — its pins (the compose file's SHA-256 and each image's local `sha256:` ID), who approved it and when, and `state` (`none`, `ready`, or `stale` with the reasons). `project` limits it to one project; an unknown one is `404`. The document says `images_checked: false`: image IDs need Docker, so only the compose file's pin and the stored pins' shape are checked (a missing SHA-256, no image IDs, or an image the stored IDs do not cover is `stale`). Read-only; declaring or removing a context has no route |
| `GET /api/v1/learning/rules?project=P` | The MCP tool `agimaestro_learning_rules` answer, and the same document `agimaestro learning rules --json` prints (ADR 0016 §5): every learning rule with its counters, its expiry and whether it is active, the tombstones an undo left, whether the automatic suppression is on, and `routing` — the verified-fix success per check family and writer model, with the pairs under five samples marked unmeasured. `project` limits the rules to one project; the routing table is a measurement over every project's repair records. Read-only; undoing a rule and turning the suppression off have no route |
| `GET /api/v1/runtime/sources?project=P` | What `agimaestro runtime list --project P --json` prints, without the raw `spec`: each source's `source_id`, `kind`, `display_spec` (the masked form), `created_at`, `last_pulled_at`, `last_error`, and the project's `runtime_exposure`. `project` is required; an unknown project is `404`. Read-only |
| `GET /api/v1/mcp/clients` | Every registered MCP client, as `agimaestro mcp list` shows it (`mcp_auth.list_clients`): `client_id`, `name`, `kind`, `created_at`, `last_used_at`, `expires_at`, `revoked_at`; never a token or its hash. Read-only; registering and revoking are the off-machine families `mcp.register`/`mcp.revoke` |
| `GET /api/v1/apply-policy?project=P` | What `agimaestro apply-policy show` prints (`apply_policy.policy_document`, one builder for both): with `project`, that project's `effective_policy` and its `source`; without, every `stored` policy and the `default`. An unknown project is `404`. Read-only; setting or removing the policy is the critical families `apply_policy.set`/`remove` |
| `GET /api/v1/benchmarks?project=P` | The MCP tool `agimaestro_benchmarks` answer, and the same document `agimaestro bench list --json` prints (ADR 0017 §3): per project the benchmarks (name, argv, parser, metric, unit, direction, budget, timeout, `needs_app`) and the UI flows (name, start, steps, timeout) with the `source` each came from, the entries that were refused with the reason, the repository's approval state (`absent`, `pending`, `changed` or `approved`), each source's counts, and the latest measurements with their status and reason (at most 20 per project). `project` limits it to one project; an unknown one is `404`. Read-only; approving the repository's entries is human-only and has no route, and nothing here runs a benchmark |
| `GET /api/v1/tools` | The document `agimaestro tools status` prints (`tool_runner.tools_status`): the container runtime (whether it is reachable, its command and its server version) and every pinned tool with its image, whether that image is present, the holder container, its PATH binary, its effective mode, the reason it is unavailable and its pinned assets with their presence. Read-only: it never pulls an image and never runs one, and `tools pull` has no route. When a tool's pinned image is not present locally (no container runtime, or the image not pulled) and the tool is not `container_only`, it runs that tool's own `--version` binary on the `PATH` to report the version it answers; semgrep's environment switches its version check and metrics ping off, so that call never reaches the network |
| `GET /api/v1/settings` | Every setting of `config.toml` the program reads (ADR 0019 §2.3), built from one tuple of groups (`gui_settings.SETTINGS_GROUPS`) and never from dumping the whole file: `{"groups": [{"table", "label", "kind", ...}], "settings": [...], "count": n}`. A `keys` group is a plain table (`[engine]`, `[policy]`, `[repair]`): one entry per key with `key` (dotted, `engine.max_jobs`), `value` (the effective value, read by the program's own reader), `default`, `source` (`default` when `config.toml` does not set the key, `config` when it does; `project` is reserved for a setting a project row supplies and no setting produces it today), `type` (`integer`, `number`, `boolean`, `string`, `choice`, `string_list`, `path` or `url`), `applies` (`next_job` when the program reads the setting each time it uses it, `engine_restart` when the Engine reads it once at its start, so a change needs a restart, `immediate` when the running Engine follows the file within seconds), `description`, and the `minimum`/`maximum` or the `choices` the code defines. A `list` group is an array of tables (`[[rubrics]]`, `[[benchmarks]]`, `[[ui_flows]]`): `items` is the entries the file holds and `item_schema` describes one entry (`name`, `type`, `required`, `choices`?, `description`). A `map` group is a family of dotted tables (`[profiles.<name>]`, `[backends.<name>]`, `[budget.<kind>.<pool>]`, `[quota.reserve.<pool>]`): `entries` is the entries the file holds, keyed by their name, and `entry_schema` describes one entry. `settings` is the flat view of every `keys` setting, in the same order, and `count` is its length. No answer carries a credential — none lives in `config.toml`: the webhook's address and format are in `secrets.toml`, the Engine's token and the MCP clients' tokens in the data directory, and the GUI password's hash in `gui-password.json`. A table the program would refuse is `400` naming the table. The same document is the bound of what the GUI may write: `config.set` and `config.reset` refuse a key it does not name, and `config.set_table` refuses a table it does not describe (see [The decisions](#the-decisions)) |
| `GET /api/v1/upkeep?limit=N` | What the program did by itself ([ADR 0025](adr/0025-the-program-looks-after-itself.md) §6), the same document `GET /ui/api/upkeep` answers and `agimaestro upkeep --json` prints: `enabled` (`[upkeep] enabled`), `last_check`, `actions` (the journal's newest rows, `?limit=` fifty by default and two hundred at most, each with `action_id`, `kind` (`REPAIR`, `TUNE`, `UPDATE` or `REVERT`), `code`, `subject`, `project_key`, `decided_by` (`rule`, `advisor` or `owner`), `status` (`DONE`, `FAILED`, `KEPT`, `REVERTED` or `UNDONE`), `reason`, `error`, `before`, `after`, `metric`, `can_undo`, `created_at` and `updated_at`), `counts` (`last_7_days` and `failed_last_7_days`), `learned` (the settings the program tuned itself, each with its `value`, the code's `default`, its `reason`, `decided_by`, `set_at` and `action_id`), `review` (the advisor's last upkeep review: `at`, `status`, `notes`, `accepted`, `dropped`, or `null`) and `update` (`mode`, `current`, `available`, `status`, `checked_at`, `reason` (why the last check has no better answer, else `null`), `blockers`, `can_install`, `command` and `last_result`). Read-only: it writes nothing and asks no origin |
| `GET /api/v1/alerts` | The program's warnings and errors with their remedies (`alerts.collect`), the same document the MCP tool `agimaestro_alerts` returns and the GUI's bell lists (see [Alerts](#alerts)). Read-only: it writes nothing and starts no backend CLI, but it does run the same read-only status probes `/tools` and the Engine screen run — the container runtime's own status command (and, for a tool whose image is not present, that tool's `--version`) and the platform's autostart query — each cached (the document for 30 seconds, the two probes for five minutes), so a refresh does not start them again |

### Notifications

`GET /api/v1/notifications` answers the recent rows of `notification_outbox` ([ADR 0015](adr/0015-engine.md) §6),
newest first, and `count`:

```json
{
  "notifications": [
    {
      "notification_id": 12,
      "project_key": "svc",
      "event": "REPORT_READY",
      "kind": "REPORT_READY",
      "severity": "info",
      "title": "The report for svc is ready for review",
      "ids": {"run_id": "RUN-20261207T190000Z"},
      "link": "C:\\Users\\me\\AppData\\Local\\agi-maestro\\reports\\RUN-20261207T190000Z",
      "channels": {
        "desktop": {"state": "sent", "reason": null},
        "webhook": {"state": "skipped", "reason": "the webhook channel is off in [notifications]"}
      },
      "attempts": 1,
      "last_error": null,
      "status": "PENDING",
      "new": true,
      "created_at": "2026-12-07 19:00:00"
    }
  ],
  "count": 1
}
```

- `event` is the kind code (`REPORT_READY`, `PR_OPENED`, `PR_MERGED`, `DELIVERY_FAILED`, `JOB_FAILED`,
  `JOB_NEEDS_ATTENTION`, `QUOTA_PARKED`, `TOOL_IMAGE_MISSING`, `BUDGET_EXHAUSTED`, the GUI's `GUI_PASSWORD_SET`,
  `GUI_PASSWORD_RESET` and `GUI_LOCKED`, and the model notices' `TABLE_CHANGED`, `PROPOSAL_WAITING`, `NEW_MODELS`,
  `MODELS_REMOVED`, `MEASURED`, `MODEL_WITHDRAWN`); `kind` is the same value, kept for the model notices' older
  shape.
- `severity` is `info`, `warning` or `error`.
- `title` is a short English sentence the program builds, never repository text; `ids` holds the run, job or
  execution ids and `link` is the report path or the pull request URL.
- `channels` is the state of each channel: `pending`, `sent`, `failed` or `skipped`, with the reason a channel was
  skipped. `attempts` and `last_error` are the delivery retries and the last scrubbed error.
- `status` and `new` are the model notices' own delivery state: a read never marks one delivered, so the chat still
  sees it as new.
- The webhook's address is never part of an answer. `GET /api/v1/notifications/webhook` answers whether one is set,
  its origin (the scheme and the host only) and its format, and nothing else: never the path, the query, a masked
  address or the secrets file's path. Setting and removing it are the families `notify.webhook_set` and
  `notify.webhook_remove`; the terminal's `agimaestro notify webhook set` is the same code path.

The event stream's `event: notification` carries the same document.

### Usage

`GET /api/v1/usage?period=&by=` answers the usage and quota dashboard ([ADR 0016](adr/0016-additions.md) §2), the
same document `agimaestro usage --json` prints and the MCP tool `agimaestro_usage` returns:

- `period` is `today` (the calendar day in UTC), `7d`, `30d` or `month` (the calendar month to date), and `by` is
  `project`, `kind`, `pool` or `model`; both default to `today` and `project`, and an unknown value is `400`.
- `totals` and `groups` count the dispatches that really ran (`SKIPPED`, `BUDGET_EXHAUSTED` and `PENDING` rows sent
  nothing) plus the advisor's turns, which have no project and form the group `advisor`.
- `period.cut_to_days` is the `[retention] record_days` a longer period was cut to, and `null` when it was not cut.
- `quota.windows` carries one entry per `(pool, window)` with its latest sample, its reset time and a `forecast`:
  `{"status": "known", "runs_out_at", "seconds_left", "percent_per_hour", "samples", "before_reset", "exhausted"}`
  or `{"status": "unknown", "reason", "reason_code"}`. `seconds_left` is measured from now and is never negative: a
  run-out time that has passed is `seconds_left: 0` with `exhausted: true`. A pool no reader reports is listed in
  `quota.pools_without_reader` and appears as a window whose forecast is `unknown` with that reason.
- `reason_code` is the stable code of the English `reason` — `no_reader`, `no_sample`, `no_reset`,
  `too_few_samples`, `no_consumption`, `no_percentage`, `unreadable_time` or `already_reset` — so the GUI localizes
  it instead of showing the English text. A known forecast carries `reason_code: null`.
- Every window also carries `read_at`, `stale` and `expired`. `stale` is `true` when the reading is older than two
  refresh intervals (the Engine re-reads the quota every 30 minutes, `quota_refresh.STALE_AFTER_SECONDS`) or when no
  Engine refresh produced it at all (a snapshot reading with no sample), so a stale value is never presented as
  current. `expired` is `true` when `reset_at` has passed: the window is over, so `percent_left` is `null` with the
  reason `"the window has already reset"` and the old value is kept apart in `percent_left_before_reset`. The
  reserve of an expired window is `off`, because the old percentage no longer means anything.
- Every window also carries `provider` and `via`: who bills the pool and which CLI serves it. `agy`'s pools are the
  Google account's Antigravity quota whatever model names they carry, so "Claude and GPT models" is
  `google-antigravity`/`agy` and not Anthropic's; `vibe`'s pools are `mistral`/`vibe`, `claude`'s
  `anthropic`/`claude`, `codex`'s `openai`/`codex` and `local`'s `local`/`ollama`. A pool whose name names none is
  `null` in both, never a guess.
- Every window also carries `capacity` ([ADR 0023](adr/0023-claude-code-worker-and-small-pools.md) §3): how many calls
  the whole window holds, measured from its samples and the calls recorded in between —
  `{"calls_per_window", "percent_per_call", "calls", "pairs", "detail"}`, with `calls_per_window: null` and the reason
  in `detail` when the window was not measured (fewer than two sample pairs or fewer than five calls). A pool's
  capacity is its longest window — weekly, else 30d/monthly, else daily — never its five-hour one, which is a rate
  limit. The eligibility table excludes a model whose pool is measured below
  `[policy] min_relative_capacity` (0.5 by default) of the largest pool of the same backend (`QUOTA_TOO_SMALL`), and
  below `[policy] min_calls_per_window` when that absolute floor is set (it is 0, off, by default).
- `remote_embeddings` is the remote embedding provider's own count ([ADR 0021](adr/0021-optional-remote-embedding-providers.md)
  §5): one entry per provider with a row today, plus the configured one when it has none yet — `provider`
  (`remote:<name>`), `name`, `requests`, `failures`, `last_error`, `last_failure_at`, `daily_limit` and `day`. A
  remote embedding request is counted like a model call, and the key is never part of the answer.

`POST /ui/api/usage/quota-refresh` is the Usage screen's refresh button: it re-reads every installed backend's quota
now (`quota_refresh.refresh_quotas`, the same path discovery and `quota_reserve.read_pool_quota` use) and answers
`{"at", "samples": {pool: count}, "written", "backends": [{"backend", "samples", "error"}], "errors", "reason",
"cached"}`. It needs a GUI session, the exact same-origin `Origin` and `X-AGI-Maestro: 1`, exactly as every other
`/ui/api` POST; the bearer token reaches none of them. A second call within `QUOTA_REFRESH_MIN_SECONDS` (60 s) answers
the last answer with `cached: true` instead of starting another read. `reason` is
`"no installed backend in the latest discovery snapshot"` when there is nothing to read, and a reader that raises or
times out is named in `errors` and leaves the last sample as it is.

### The folder picker

The register form needs a folder, and a browser cannot offer one: `POST /ui/api/folders/pick` opens the operating
system's own folder window on the machine the Engine runs on, in a child process (`agi_maestro.folder_picker` — never a
window inside the Engine), and answers when it closes:

```json
{"start": "C:\\GitHub", "title": "Choose the repository"}
```

```json
{"status": "PICKED", "path": "C:\\GitHub\\App"}
{"status": "CANCELLED"}
{"status": "UNAVAILABLE", "reason": "NO_DISPLAY"}
```

`reason` is one of `NO_DISPLAY` (no `DISPLAY` and no `WAYLAND_DISPLAY` on Linux), `NO_DIALOG` (no tkinter and none of
the platform's dialog tools), `TIMEOUT` (five minutes, then the child is closed) and `FAILED` (the child printed no
answer). One window at a time: a second request while one is open is `409 {"error": "busy", "status": 409}`. The
request waits in its own thread, so every other route is served meanwhile, and `engine stop` closes the child instead
of waiting for the window. The child prefers what its platform calls its own dialog — macOS `osascript`'s
`choose folder`, Linux `zenity` then `kdialog`, then tkinter everywhere they are missing — and prints one JSON line,
UTF-8, so a path keeps every letter it has.

When the answer is `UNAVAILABLE`, the GUI shows its own picker, and these two reads feed it:

| Route | Answer |
|---|---|
| `GET /ui/api/folders?path=<p>` | `{"path", "parent", "roots", "home", "folders": [{"name", "path", "repo"}], "truncated"}`: the folders of one directory (`path` absent is the user's home), sorted by name ignoring case, at most 500, hidden ones left out (a leading dot, and on Windows the hidden or system attribute), each marked `repo` when it has a `.git` entry. `parent` is `null` at a drive's root, `roots` is every drive on Windows and `["/"]` elsewhere. A folder that cannot be read is `400` with the sentence |
| `GET /ui/api/folders/describe?path=<p>` | `{"path", "exists", "folder", "repo", "repo_root", "branch", "suggested_key", "suggested_name", "registered_as"}`: what the program sees at the path the owner is typing. `suggested_key` is `cli.slug` of the repository root's name, made unique against the registered projects (`-2`, `-3` ...) and always valid for `register`; a repository that is registered already keeps the key it has. `registered_as` names the project that repository is registered as, or `null`. A path that does not exist is not an error: `exists: false` |

Both need a GUI session, exactly as the pick does, and neither is part of `/api/v1`.

### Alerts

`GET /api/v1/alerts` answers the program's warnings and errors with their remedies ([ADR 0018](adr/0018-gui.md) §2),
the same document the MCP read tool `agimaestro_alerts` returns and the GUI's bell lists:

```json
{
  "alerts": [
    {
      "id": "job_failed:JOB-20261214T100000Z-1a2b3c4d",
      "code": "job_failed",
      "severity": "error",
      "subject": {"kind": "job", "id": "JOB-20261214T100000Z-1a2b3c4d", "label": "audit job JOB-…"},
      "since": "2026-12-14T10:00:00+00:00",
      "title": "The audit job JOB-… failed",
      "detail": "The job ended FAILED with: the verification worker crashed. The second-pass verification recorded WORKER_EXCEPTION: FileNotFoundError: …",
      "remedy": {
        "text": "The verification worker crashed before it answered, so the audit stopped with the reason above. …",
        "command": "agimaestro recover-verification --project svc --run-id RUN-… --action requeue",
        "screen": "/ui/jobs/JOB-20261214T100000Z-1a2b3c4d",
        "operation": {
          "family": "verification.recover",
          "payload": {"project_key": "svc", "run_id": "RUN-…", "action": "requeue"},
          "label": "Requeue the verification"
        }
      },
      "params": {"job_id": "JOB-…", "kind": "audit", "project_key": "svc", "state": "FAILED", "reason": "…"},
      "dismissed": false
    }
  ],
  "counts": {"error": 1, "warning": 0, "info": 0},
  "generated_at": "2026-12-15T12:00:00+00:00"
}
```

- **`id` is stable and carries the subject:** `"<code>:<subject>"`, e.g. `job_failed:JOB-…`,
  `quota_unreadable:mistral`, `report_waiting:RUN-…`. An alert whose facts change gets a new id — a job that fails
  twice is two ids, and a pool that becomes readable loses its alert — so a dismissal never hides a new fact.
- **`code`** is one of `job_failed`, `verification_parked`, `report_waiting`, `lost_process`, `quota_unreadable`,
  `quota_low`, `engine_stopped`, `autostart_missing`, `advisor_missing`, `advisor_panel_unsupported`,
  `attestation_drift`, `cli_updated`, `models_changed`, `backends_changed`, `model_identity_changed`,
  `model_review_failed`, `quota_pool_unknown`, `published_index_unreadable`, `routing_missing`,
  `routing_unhealthy`, `tool_missing`, `notification_failed`, `repo_unwritable`, `repo_missing`,
  `repositories_unregistered` and `disk_low`. The GUI localizes by it; the advisor reads `title` and `detail`.
- **`severity`** is `error`, `warning` or `info`, and the document lists the errors first, then the newest of each
  severity.
- **`subject`** is what the alert is about: `kind` is `job`, `run`, `project`, `pool`, `engine`, `tool`, `advisor` or
  `notification`, with its `id` and a human `label`.
- **`since`** is when the facts began, or null when the record does not date them.
- **`title`** is one English line; **`detail`** is the facts the program recorded, scrubbed exactly as `jobs show`
  scrubs a log line, so a token that reached a job's error is `<REDACTED>`.
- **`remedy`** is what fixes it: `text` in plain words, `command` a terminal command when the fix is human-only (the
  GUI never runs it), and `screen` the GUI route where the owner acts (`/ui/runs/RUN-…`, `/ui/jobs/JOB-…`,
  `/ui/projects/<key>`, `/ui/usage`, `/ui/models`, `/ui/engine`, `/ui/settings`).
- **`remedy.operation`** is the GUI operation that fixes it, when the fix is one of the Routine families of
  [ADR 0019](adr/0019-full-control-from-the-gui.md) §2.1: `family` (the registry's name, e.g. `verification.recover`),
  `payload` (exactly what the family's preview takes, so the GUI can preview it as it is) and `label` (the English
  label the GUI shows). The `command` stays: it is the same fix, and the terminal is still a way to run it. The
  alerts that carry one are `job_failed` of a parked job (`jobs.resume`), of an audit whose verification worker
  crashed (`verification.recover` with `action: requeue`) and of an audit that failed (`audit.start`), `lost_process`
  (`audit.start`), `report_publish_failed` (`jobs.resume`), `notification_failed` (`notify.test`),
  `model_review_failed` (`models.review`),
  `verification_parked` (`audit.start`, which resumes the parked verification), `autostart_missing` (`engine.install`),
  `tool_missing` (`tools.pull`, named for that one tool), `routing_missing` and `routing_unhealthy` (`models.setup`, or
  `routing.proposal.approve` for a notice whose proposal waits), `models_changed` (`routing.proposal.approve` while a
  proposal waits, else `models.review`) and `disk_low` (`maintenance.prune`, the retention pass the Engine screen
  runs). An alert whose fix is a screen alone — `report_waiting`, `quota_low`, `permission_waiting`,
  `attestation_drift`, `model_identity_changed`, `cli_updated`, `embedding_remote_failed`, `engine_stopped` and
  `repo_unwritable` — carries no `operation`. `repo_missing` and `repositories_unregistered` carry `project.register` when one folder is the
  answer, filled in with the key and the path the owner is looking at.
- **A notice that is over stops being an alert.** A `routing_unhealthy` alert raised from a model notice is reported
  only while its fact holds: a `PROPOSAL_WAITING` notice while that version is still the pending proposal, and a
  `MODEL_WITHDRAWN` or `MODELS_REMOVED` notice while the ACTIVE table still misses a model or no newer table was
  activated after it. `repo_unwritable` clears once a job of the project succeeded or one of its audit runs reached
  `READY_FOR_REVIEW`/`COMPLETED` after the failure, and `notification_failed` once that channel delivered a newer row.
- **`params`** carries the values the GUI's localized texts need: the job id, the pool name, the reason, the number of
  days, the retry time, the provider and the CLI of a pool.
- **`dismissed`** is true for an alert the owner dismissed. It stays in the list and does not count toward `counts`.
- **`counts`** counts the alerts that are not dismissed, per severity.
- **The read is cached for thirty seconds.** The document is rebuilt from the records, and the GUI's Overview card
  and its bell read it together, so the route keeps its answer for `ALERTS_CACHE_SECONDS` (30 s) inside the API
  object and the MCP tool keeps its own for the same time per data directory (`alerts.cached_document`); a dismissal,
  a restore, a committed operation, an answered permission card and a cancelled job drop both, and a quota refresh
  drops the route's own (the samples it wrote are what a quota alert is built from). The two slow sources
  are cached for five minutes and never block: the pinned tools
  (`tool_runner.tools_status`) and the autostart entry (`runner._autostart_status`) are computed in a background
  thread on the first read, and until that answer exists the document says nothing about tools or autostart — no
  alert rather than a wrong one.

**Where each code comes from.** Every code is one small function of `alerts.py`, and each reads the builder that
already computes the fact, never a copy:

| `code` | The record it reads |
|---|---|
| `job_failed` | an Engine job `FAILED` or `NEEDS_ATTENTION` in the last 14 days (`engine_jobs`), with its reason and, for an audit, the verification queue's `last_error_code`/`last_error_message`; a failed audit, maintenance or model job stops being an alert once a later job of the same kind and project succeeded |
| `verification_parked` | a `verification_dispatch_queue` row `QUEUED` or `RETRYABLE_FAILURE` with attempts left and a `next_attempt_at`, whose run is still in a verification state |
| `report_waiting` | a run `READY_FOR_REVIEW`: `info` before three days, `warning` after |
| `lost_process` | `audit_launcher.lost_process_projects`, the answer `GET /api/v1/projects` reports `lost_process` from |
| `quota_unreadable` | a pool of `GET /api/v1/usage`'s `quota.windows` none of whose windows carries a percentage, with the reader's reason and the pool's provider |
| `quota_low` | a window of the same document whose `reserve.state` is `active`, with the percentage and the reset time |
| `engine_stopped` / `autostart_missing` | the status document's `engine`: `runner.live_engine_state` and the autostart entry `engine status` reports |
| `advisor_missing` / `advisor_panel_unsupported` | `[advisor]` and `advisor.panel_supported`: no advisor is set, or the configured backend cannot run a panel turn |
| `permission_waiting` | a permission card whose turn ended and that the owner has not answered (`advisor_permissions.waiting_cards_of_ended_turns`). The card is the remedy: allowing it starts a continuation turn in the same conversation |
| `attestation_drift` | the newest probe and gate row of every model of a backend (`model_probe_runs`, `model_benchmark_runs`): every one of them an identity failure (`MODEL_SUBSTITUTED` or an attestation failure). A warning, because the likeliest cause is that the CLI changed its output format (agy did on 2026-12-20), not that every model was substituted. The detail names the CLI version the discovery snapshot recorded, and the remedy is `agimaestro models probe --reprobe`. A backend with no earlier `PASSED`/`RUNTIME_ATTESTED` result is reported too, saying plainly that the attestation failed for every model |
| `cli_updated` | a `cli_updates` row (migration 50) the Engine's version check wrote ([ADR 0016](adr/0016-additions.md) §2): an agent CLI updated itself, with the version it replaced, the version it brought, the moment it was noticed and what the `model_check` job answered. `info`, and news for seven days; a model that no longer works is `attestation_drift`'s warning |
| `models_changed` | the newest `model_list_changes` row of every backend (migration 51) the Engine's six-hourly model-list check wrote ([ADR 0016](adr/0016-additions.md) §2): the models a backend added and removed since the latest discovery snapshot, the moment it noticed them, and what it did about the ACTIVE routing table — `ACTIVATED` (a new table without the removed models), `PROPOSAL_WAITING`, `PROPOSAL_FAILED` or `NO_TABLE_CHANGE`. `info`, and news for seven days; it says how to measure the added models, because measuring them spends quota the check never spends |
| `backends_changed` | the newest record of the six-hourly check (`cli_versions.recent_backends_change`, one row of `maintenance_markers`): a CLI installed or uninstalled on this computer, a login that ended or began, or a plan a CLI reports differently. `info`, and news for seven days; the check collected a new snapshot when it happened, so the eligibility table is already the new machine's |
| `model_review_failed` | the newest `model_reviews` row ([ADR 0024](adr/0024-the-advisor-keeps-the-routing-table.md) §2), when it ended `FAILED` or `REJECTED`: its recorded error, the model it tried and the `models.review` operation as the remedy. A warning; the review is asked again after 1, 2, 4 and then 7 days while the same failure repeats |
| `quota_pool_unknown` | the latest discovery snapshot: a backend whose `read_quota` reports a pool no model of that backend names, and that `quota_capacity.reconcile_pools` cannot match by family hint. A warning that names both sides, because such a pool is never skipped when it is nearly empty and its capacity is never measured |
| `published_index_unreadable` | the newest `model_evidence_reports` rows of the program's own read of the published index: two `NO_PUBLISHED_INDEX` answers in a row. A warning, and it says the table still works on real outcomes; it clears by itself when one read answers |
| `routing_missing` | `model_catalog.routing_table_health` answering `INVALID` with the registry's own "no measured table" message: a fresh installation that has no routing table yet. A warning, not an error: nothing is broken, the table has not been built |
| `routing_unhealthy` | `model_catalog.routing_table_health` and the model notices (`MODELS_REMOVED`, `MODEL_WITHDRAWN`, `PROPOSAL_WAITING`), read without marking them delivered |
| `tool_missing` | `tool_runner.tools_status`: a pinned tool or asset a profile needs is not present (an optional tool is never reported) |
| `notification_failed` | a `notification_outbox` row one of whose channels failed, with the channel and its reason |
| `repo_unwritable` | a recorded failure — an event's details or a job's error — that names the repository path and one of `FileNotFoundError`, `PermissionError`, `WinError 2`, `WinError 5` or `Errno 13`. An event's details are stored as JSON, so the JSON-escaped form of the path is matched too. The check never writes: it does not create a probe file in the repository |
| `embedding_remote_failed` | today's `embedding_remote_usage` row of a remote embedding provider ([ADR 0021](adr/0021-optional-remote-embedding-providers.md) §5): its failures with the last reason, or its requests at the daily limit. The remedy is the Settings screen; matching kept working either way |
| `repo_missing` | a project whose registered folder is not there any more ([ADR 0025](adr/0025-the-program-looks-after-itself.md) §1), with the folders `upkeep.repairs.moved_candidates` found: the repair's own scan, so every folder it names holds the project's recorded root commit and no other project registers it. None means no folder beside the old one has that root commit, more than one means the choice is the owner's, and the alert names up to five. The repair registers the one folder; this is what stays when it could not |
| `repositories_unregistered` | Git repositories beside the registered ones and among the Antigravity projects that no project registers: at most one `info` alert, naming up to five. Its id is a digest of the set, so dismissing it hides exactly those folders and a new one shows again. The remedy is `project.register`, filled in with the first folder |
| `disk_low` | under 2 GB free on the data directory's disk (`upkeep.repairs.data_disk_free`, the measurement the repair reads and re-reads after its retention pass). A `warning` that clears by itself; the remedy is `maintenance.prune`, with `agimaestro maintenance prune` as its command, and the repair runs that pass once a day while it stays under the mark |

**The two GUI actions.** `POST /ui/api/alerts/<id>/dismiss` and `POST /ui/api/alerts/<id>/restore` store and remove
one dismissal each, in `alert_dismissals`. Both need a GUI session cookie (the bearer token reaches neither) and the
same-origin `Origin` and `X-AGI-Maestro: 1` of every other `/ui/api` route; a request without a session is `401`.
`dismiss` answers `{"alert_id", "dismissed": true, "dismissed_at"}` and keeps the first moment when the same id is
dismissed twice; `restore` answers `{"alert_id", "dismissed": false}` and changes nothing for an id that was not
dismissed.

**The MCP tool.** `agimaestro_alerts` answers the same document, read-only, and is on the `advisor-panel` allow-list.
It keeps its own copy for thirty seconds per data directory (`alerts.cached_document`) and passes the cached autostart
entry the route passes (`alerts.autostart_document`), so an advisor turn that reads the alerts never waits for a
platform tool. Its `include_dismissed` argument is false by default, so the advisor reads what still needs the owner;
`true` returns the dismissed alerts too, with `dismissed: true`. The counts are the same either way.

### Jobs

| Endpoint | Answer |
|---|---|
| `POST /api/v1/jobs` | One audit, through exactly the MCP guards |
| `POST /api/v1/jobs/<job_id>/cancel` | The same cancellation `agimaestro jobs cancel` asks for |

`POST /api/v1/jobs` takes:

```json
{
  "kind": "audit",
  "project_key": "svc",
  "profile": "standard",
  "checks": "+PERF-HOTPATH,-UI-STATES",
  "force": false,
  "replace_pending_report": false
}
```

`kind` must be `audit`; any other kind — a model measurement included — is `400`. `profile` and `checks` are the
user's choice, exactly as in the chat: an unknown profile or a bad `checks` spec is `400` and starts nothing.
`project_key` must name a registered, enabled project and be shaped like a project key (lowercase letters, digits,
`_` and `-`): anything else is `400` and creates no file, the launch lock included.

The request goes through `audit_launcher.start_audit_now`, the same function the MCP tool calls, with the trigger
`api`. So it answers exactly what the chat answers, with the same statuses and fields:

| Status | Meaning |
|---|---|
| `STARTED` | The audit job is queued; `job_id` follows it |
| `ALREADY_RUNNING` | An audit of that project is already queued or running |
| `AUDIT_WAITING_FOR_USER` | The audit is parked on an Engine job in `NEEDS_ATTENTION`; the answer carries `job_id`, `resume_command` and `cancel_command` |
| `REPORT_WAITING_FOR_REVIEW` | The last report still waits for the user's decisions; `replace_pending_report` replaces it |
| `REPORT_IN_USE` | The waiting report cannot be replaced: a fix of it is running or approved |
| `NO_CHANGES` | The code has not changed since the last audit; `force` audits it anyway |
| `FIX_IN_PROGRESS` | A fix is running on the project |
| `VERIFICATION_PARKED` | The audit's second-pass verification waits for a retry; the answer names the time |
| `DAILY_LIMIT_REACHED` | Three audits were already started from the chat or the API in 24 hours |

The API counts toward the same daily limit as a chat audit: both write `AUDIT_NOW_LAUNCHED_FROM_CHAT`, which is what
the limit counts. A terminal (`audit-now`) and a schedule are unlimited and write `AUDIT_JOB_ENQUEUED` instead.

`POST /api/v1/jobs/<job_id>/cancel` answers the job document. A `QUEUED`, `WAITING` or `NEEDS_ATTENTION` job becomes
`CANCELLED` at once; a `RUNNING` one only gets `cancel_requested`, and the Engine kills its process tree and marks it
`CANCELLED`. An unknown job is `404`.

### The event stream

`GET /api/v1/events` is a server-sent event stream:

- each job state change is one `event: job` with the job's `job_id`, `kind`, `project_key`, `state`, `step` and
  `updated_at`;
- each new notification is one `event: notification` with the same document `GET /api/v1/notifications` returns
  (its `notification_id`, `project_key`, `event`, `severity`, `title`, `ids`, `link`, `channels`, `attempts`,
  `last_error`, `status`, `new` and `created_at`);
- the stream polls the database every second on a short-lived connection, sends a `: keep-alive` comment every 15 s
  and ends after an hour, so the client reconnects;
- it re-reads `engine-token` on every poll: `engine rotate-token`, or deleting the file, ends an active stream at
  once instead of leaving it open for the rest of the hour;
- a stream authenticated by the GUI session cookie re-checks that session on every poll, and a bearer token that did
  not authenticate is not a credential: the stream checks only the session, so an invalid `Authorization` header
  never ends a cookie stream;
- at most 8 streams run at once; a ninth gets `503`. A stream holds one of the 16 connection slots while it runs.

```
event: job
data: {"job_id": "JOB-20261207T190600Z-1a2b3c4d", "kind": "audit", "project_key": "svc", "state": "RUNNING", ...}

: keep-alive
```

## The GUI's routes

The Engine also serves the GUI under `/ui/` on the same listener ([ADR 0018](adr/0018-gui.md) §1, and
[gui.md](gui.md) for the whole picture). These routes are not part of `/api/v1`: an unlisted `/api/v1` path is still
`404`, and the never-over-HTTP list below is unchanged.

| Route | Answer |
|---|---|
| `GET /ui/`, `GET /ui/<path>` | The packaged `ui/` files: `index.html` for `/ui/` and for any path without an extension (client-side routes), a fixed MIME map for `.html`, `.js`, `.css`, `.json`, `.svg`, `.png` and `.woff2`, `404` otherwise. The resolved path must stay inside the directory, a symlink is refused, and there is no directory listing |
| `GET /ui/api/state` | `{"password_set": bool, "password_set_at": ISO or null, "signed_in": bool, "locked_until": ISO or null, "elevated_until": ISO or null, "setup_token_required": bool}`. No session needed and nothing secret. `elevated_until` is when this session's elevation window ends, or null when it is closed ([ADR 0019](adr/0019-full-control-from-the-gui.md) §2.2); `setup_token_required` says the first visit needs the one-time token `agimaestro gui` printed, and the token itself is never in an answer |
| `POST /ui/api/password` | `{"password", "setup_token"}`: set the password when none is set, raise `GUI_PASSWORD_SET` and sign in (the cookie). `403 {"error": "setup_token_required", "message"}` without the one-time token, checked before the rules; `409` when one is already set; `400 {"error": "password_rule", "rule": "too_short"\|"repeated"\|"run"\|"common", "message"}` when it breaks a rule |
| `POST /ui/api/session` | `{"password"}`: sign in. `401 {"error": "wrong_password", "attempts_left"}` or `423 {"error": "locked", "locked_until"}`; `409 {"error": "password_not_set"}` when none is set |
| `POST /ui/api/logout` | End this session and clear the cookie |
| `POST /ui/api/elevate` | `{"password"}` → `{"elevated_until"}`: a correct GUI password opens this session's ten-minute elevation window. Needs a session; `400` without a password, `403 {"error": "wrong_password", "attempts_left"}` for a wrong one (it counts toward the same lock as sign-in) and `423 {"error": "locked", "locked_until"}` while the lock is on |
| `POST /ui/api/password/change` | `{"current", "new"}`: needs a session; on success every other session ends (the epoch is bumped) and this client gets a fresh cookie |
| `GET /ui/api/advisor/state` | `{"configured": bool, "backend": str or null, "model": str or null, "panel_supported": bool, "hint": str or null, "running_turn": turn_id or null, "permission_mode": str, "permission_modes_offered": [str], "workspace": [str], "workspace_refused": [str]}`. `hint` names Settings > Advisor, then `agimaestro advisor set` as the alternative, when none is configured, and `running_turn` is the panel turn that is running. `panel_supported` is whether the configured backend can run a panel turn at all; when it is false the hint also names the backends the panel supports. `permission_mode` is the mode the next turn runs in and `permission_modes_offered` the modes the installed CLI lists ([ADR 0019](adr/0019-full-control-from-the-gui.md) §3.1): the panel's badge, its password prompt before an acting turn and its `401 password_required` fallback all read them, and `workspace` is the folders the owner listed, so the panel says before the owner types anything that an acting mode with no folder refuses every turn. `workspace_refused` is the listed folders the workspace rule refuses, by path alone — the same computation the `409 workspace_required` payload's `refused` makes — so the panel shows the "invalid folder" notice on open instead of only after a refused send, and clears it once a later state says the folders are fine |
| `GET /ui/api/advisor/conversations` | `{"conversations": [{"id", "title", "created_at", "updated_at", "turn_count"}], "count"}`, newest `updated_at` first, the panel's conversations only (a `chat` session is never listed) |
| `POST /ui/api/advisor/conversations` | `{"title"?}` → `201` with the conversation. A missing title is `"New conversation"`; a title over 120 characters is `400` |
| `GET /ui/api/advisor/conversations/<id>` | The conversation with `"turns": [{"turn_id", "created_at", "question", "answer", "status", "tool_calls": [{"name"}], "screen": {...} or null, "error", "error_code"}]`, oldest first. `error` is the server's English text and `error_code` is the code the panel localizes it with (`stopped`, `timeout`, `cli_missing`, `budget`, `failed`; null for a turn that succeeded). `404` for an unknown id |
| `POST /ui/api/advisor/conversations/<id>/rename` | `{"title"}` (1-120 characters, trimmed) → the conversation. `400` for an empty or too long title, `404` for an unknown id |
| `POST /ui/api/advisor/conversations/<id>/delete` | → `{"deleted": true}`; the conversation's turns go with it. A turn running in that conversation is stopped first, exactly as the Stop button stops it (its token revoked, its waiting cards denied, its queued continuations dropped), so no orphaned CLI blocks the next turn with `409 turn_running`. `404` for an unknown id |
| `POST /ui/api/advisor/conversations/<id>/turns` | `{"message": str (1-8000 characters), "screen": {"route": str, "project_key"?, "run_id"?, "finding_id"?, "job_id"?} or null, "password"?}` → `202 {"turn_id", "elevated_until"}`. `elevated_until` is when the window a correct password opened ends, exactly as the operations answer it. `409 {"error": "turn_running"}` when a panel turn is already running (one at a time for the whole GUI), `409 {"error": "no_advisor"}` when none is configured, `409 {"error": "advisor_backend_unsupported", "backend": <name>}` when the configured backend has no per-launch MCP attachment (see below), `404` for an unknown conversation. In an acting mode (`[advisor] permission_mode` other than `read`) it also needs the elevation window or `password`: `401 {"error": "password_required"}` without either, `403 {"error": "wrong_password", "attempts_left"}` for a wrong one, `423 {"error": "locked", "locked_until"}` while the GUI is locked; `409 {"error": "permission_mode_unsupported", "mode", "offered": [str]}` for a mode the installed CLI does not list, and `409 {"error": "workspace_required", "mode", "reason", "refused": [str], "problems": [str], "workspace": [str], "message"}` for an acting mode with no usable `[advisor] workspace`, where `reason` is `missing` for an empty list and `invalid` for a folder the advisor may not work in (`refused` names those folders by path, and `problems` carries the English sentence of each) ([ADR 0019](adr/0019-full-control-from-the-gui.md) §3.2, §3.4) |
| `GET /ui/api/advisor/turns/<turn_id>/stream` | `text/event-stream`, read with `fetch` (not `EventSource`): `delta` (`{"text"}` appended answer text), `tool` (`{"name"}` a tool call the advisor made), `permission_request` (`{"request_id", "tool_name", "summary", "expires_at"}`: a card the CLI asked for, [ADR 0019](adr/0019-full-control-from-the-gui.md) §3.3), `permission_answer` (`{"request_id", "status", "scope", "answered_by", "answered_at"}`: the owner's answer, or the denial of a stopped or ended turn), `done` (`{"status": "OK"\|"FAILED"\|"TIMEOUT"\|"STOPPED", "answer", "error", "error_code"}`: the English `error` text stays, and `error_code` is the code the panel localizes it with — `stopped`, `timeout`, `cli_missing`, `budget` or `failed`, and null for a turn that succeeded), and a `: keepalive` comment every 15 s. The stream always replays the turn from its start: every `delta`, `tool`, `permission_request` and `permission_answer` event so far, in order, then the live ones, then `done`, so a client that opens or reopens it starts the answer and the tool chips from empty. A finished turn answers one `delta` with its stored answer, its `tool` events and `done`; an unknown id is `404`. The stream ends when the GUI session that opened it ends |
| `POST /ui/api/advisor/turns/<turn_id>/stop` | Stop a running turn → `{"stopping": true}`; the stream ends with `done` `STOPPED`. A turn that already finished answers `{"stopping": false}`, an unknown id is `404` |
| `POST /ui/api/decisions/preview` | `{"family", "payload"}` → `{"family", "class": "routine"\|"critical"\|"offmachine", "critical": bool, "title", "items": [{"kind", "id", "label", "detail", "before"?, "after"?}], "warnings": [str], "preview_token", "expires_at"}`. `critical` is `class != "routine"`, kept for the GUI of ADR 0018. `400 {"error": "invalid", "message", "items": [{"finding_id", "reason"}]}` when the family refuses the payload: `items` lists every refused item of a `findings.decide` batch, and a family with a single target answers `message` alone (see [The decisions](#the-decisions)) |
| `POST /ui/api/decisions/commit` | `{"family", "payload", "preview_token", "password"?, "proposal_id"?}` → `200 {"family", "result": {...}}`; `409 {"error": "state_changed"}` when the preview recomputed now differs from the token; `401 {"error": "password_required"}` for a `critical` or `offmachine` family without `password`; `403 {"error": "wrong_password", "attempts_left"}`; `423 {"error": "locked", "locked_until"}`. A `routine` family commits with the session alone |
| `POST /ui/api/ops/preview` | Exactly the mechanics, the registry and the answer of `/ui/api/decisions/preview`, which stays as its alias ([ADR 0019](adr/0019-full-control-from-the-gui.md) §2.7) |
| `POST /ui/api/ops/commit` | Exactly the mechanics, the registry and the answer of `/ui/api/decisions/commit`, which stays as its alias. A `routine` family commits with the session alone; `gui.logout_all` also answers `Set-Cookie` with the fresh session this browser is signed in with |
| `GET /ui/api/advisor/proposals?conversation=<id>` | `{"proposals": [{"proposal_id", "created_at", "expires_at", "family", "rationale", "status", "stale": bool, "preview": {...}}], "count"}`, newest first. `conversation` limits the answer to one panel conversation; without it every card is listed. `stale` is true for a pending card whose preview recomputed now differs from the basis it was made on |
| `POST /ui/api/advisor/proposals/<id>/dismiss` | → `{"status": "dismissed"}`. An expired card answers `{"status": "expired"}` and a card that already moved answers its own status; an unknown id is `404` |
| `GET /ui/api/advisor/permissions?turn=<id>` | `{"requests": [{"request_id", "turn_id", "session_id", "tool_name", "summary", "status", "scope", "answered_by", "created_at", "answered_at", "expires_at"}], "count"}`, newest first. `turn` limits the answer to one panel turn, every card of it whatever its status; without it the answer is every waiting card. `summary` is the exact command, or the file and the change, as the card shows it — never cut silently: past 8 000 characters it says how long it was. A card past its ten minutes is marked `expired` before the answer is built. Needs a GUI session ([ADR 0019](adr/0019-full-control-from-the-gui.md) §3.3) |
| `POST /ui/api/advisor/permissions/<request_id>/answer` | `{"decision": "allow_once"\|"allow_turn"\|"deny", "nonce", "password"?}` → the card with its new `status` (`allowed` with `scope` `once` or `turn`, or `denied`), `elevated_until` (when the window a correct password opened ends), `continuation_turn_id` (the turn an allow started, or `null`) and `continuation_refused` (`read_mode`, `unavailable`, or `null`). An allow that needs a continuation turn which cannot start is `409 {"error": "continuation_refused", "continuation_refused": "read_mode"\|"unavailable"}`, and the card is left `waiting`. Needs the elevation window or `password`: `401 {"error": "password_required"}`, `403 {"error": "wrong_password", "attempts_left"}`, `423 {"error": "locked", "locked_until"}`. A second answer, a replay or a wrong nonce is `409 {"error": "conflict"}`; a card past its `card_expiry` is `410 {"error": "expired"}`; an unknown id is `404`; a `decision` that is not one of the three is `400`, and so is `allow_turn` on a locked card, which offers allow-once and deny only. A correct password opens the window |
| `GET /ui/api/upkeep` | The Upkeep screen's document ([ADR 0025](adr/0025-the-program-looks-after-itself.md) §6), field for field the one `GET /api/v1/upkeep?limit=N` answers and `agimaestro upkeep --json` prints. Needs a GUI session; the bearer token reaches it not, and it is never under `/api/v1` |
| `GET /ui/api/projects/discover` | `{"projects": [{"project_id", "name", "folders", "config_file", "registered", "project_key"}], "count"}`: the list `agimaestro discover-projects` prints (`cli.discover_antigravity_projects()`), each item marked `registered` against the registered projects by resolved path, with `project_key` naming the one that covers it (or `null`). Needs a GUI session; the bearer token reaches it not, and it is never under `/api/v1` ([ADR 0019](adr/0019-full-control-from-the-gui.md) §2.6) |
| `POST /ui/api/alerts/<id>/dismiss` | → `{"alert_id", "dismissed": true, "dismissed_at"}`. Needs a GUI session; the alert stays in `GET /api/v1/alerts` with `dismissed: true` and stops counting. A second dismissal of the same id keeps the first moment |
| `POST /ui/api/alerts/<id>/restore` | → `{"alert_id", "dismissed": false}`. Needs a GUI session; an id that was not dismissed changes nothing |
| `POST /ui/api/usage/quota-refresh` | → `{"at", "samples": {pool: count}, "written", "backends": [{"backend", "samples", "error"}], "errors", "reason", "cached"}`: re-reads every installed backend's quota now and records the samples ([ADR 0016](adr/0016-additions.md) §2). Needs a GUI session; a second call within 60 s answers the last answer with `cached: true` instead of starting another read |
| `POST /ui/api/folders/pick` | `{"start", "title"}` → `{"status": "PICKED", "path"}` or `{"status": "CANCELLED"}` or `{"status": "UNAVAILABLE", "reason": "NO_DISPLAY"|"NO_DIALOG"|"TIMEOUT"|"FAILED"}`: the operating system's own folder window on the Engine's machine, in a child process (`agi_maestro.folder_picker`), answered when it closes. One window at a time (`409 {"error": "busy"}`), five minutes at most, and the child is closed when the Engine stops. Needs a GUI session |
| `GET /ui/api/folders?path=<p>` | `{"path", "parent", "roots", "home", "folders": [{"name", "path", "repo"}], "truncated"}`: the GUI's own picker, used when the window above is `UNAVAILABLE`. Only folders, sorted by name ignoring case, at most 500, hidden ones left out, `repo` when the folder has a `.git` entry. No path is the user's home; a folder that cannot be read is `400`. Needs a GUI session |
| `GET /ui/api/folders/describe?path=<p>` | `{"path", "exists", "folder", "repo", "repo_root", "branch", "suggested_key", "suggested_name", "registered_as"}`: what the program sees at the path the owner is typing, with the key `register` would give it, made unique against the registered projects. Never a `400`: a path that does not exist is `exists: false`. Needs a GUI session |

Every `/ui/api` non-`GET` needs `Origin` exactly `http://127.0.0.1:<port>` or `http://localhost:<port>` **and**
`X-AGI-Maestro: 1`, else `403`; a body is at most 16 KiB, and a `POST` is `Content-Type: application/json` as
everywhere else. The first password is created exclusively, so two first visits that race produce one password and
the loser gets the same `409`. Every `/ui/` answer carries the exact CSP of ADR 0018 §1, `X-Frame-Options: DENY`,
`X-Content-Type-Options: nosniff`, `Referrer-Policy: no-referrer` and `Cache-Control: no-store`. The `Host` check is
unchanged and unconditional: `/ui/` included.

**The advisor panel** ([ADR 0018](adr/0018-gui.md) §4). Every `/ui/api/advisor` route needs a GUI session cookie:
the bearer token never reaches one, and a request without a session is `401`. A turn runs the configured advisor
(`[advisor] backend` and `model`) as one `ask`-style turn with the conversation's last turns as context (at most 10
turns and 24 000 characters, newest kept) and the screen the owner is on, and it is recorded in `advisor_turns` with
its conversation and its screen. The MCP server is attached with a short-lived `advisor-panel` token, revoked after
the run: a session authenticated with it gets every read tool, `agimaestro_audit_now` and `agimaestro_cancel_job`,
and nothing else, so the panel never carries a decision scope and ADR 0013's project-level chat-approval opt-in does
not apply to it. `screen` values are short identifiers only (each at most 120 characters of `[A-Za-z0-9._:/-]`);
anything else is dropped by the server, so a screen can never carry a sentence or a value the client made up into
the prompt. One
turn runs at a time for the whole GUI, in a thread of the API object rather than the job queue, and a turn can be
stopped: the process tree is killed and the turn is recorded `STOPPED`. A conversation and its turns are pruned by
`[retention] record_days`, like every other record.

**Only a backend with a per-launch MCP attachment can run a panel turn.** The panel's allow-list is what the
short-lived `advisor-panel` token carries, and only a backend that takes the program's MCP server per launch
(`McpAttach.FLAG`: `claude`, `codex`) is given that token. A `REGISTRATION` backend (`vibe`, `agy`) would run the
turn with its registration's long-lived token, so the panel refuses it: `POST .../turns` answers
`409 {"error": "advisor_backend_unsupported", "backend": <name>}`, and `GET /ui/api/advisor/state` answers
`"panel_supported": false` with a `hint` that names Settings > Advisor, then `agimaestro advisor set` as the
alternative, and the backends the panel supports.
`agimaestro ask` and `agimaestro chat` are unchanged: they keep working with every advisor backend.

**The stream replays the turn.** `GET /ui/api/advisor/turns/<id>/stream` always sends the turn from its start: every
`delta` and `tool` event so far, in order, then the live ones, then `done`. A client that opens or reopens a stream
therefore starts the turn's answer and tool chips from empty and never shows a fragment twice. A running turn keeps
its events in memory, bounded to 4 MB of answer text: past that, the events already kept stay, no further `delta` is
stored, and the rest of the answer arrives with `done.answer`. A finished turn answers one `delta` with its stored
answer, its `tool` events and `done`. The stream re-checks its GUI session on every poll, so signing out,
`gui --logout-all` or a password change ends it, as it ends the `/events` stream.

**A turn that fails before or outside its CLI is still a turn.** A budget refusal, a missing CLI or an unexpected
error in the turn's thread never reaches the CLI, but the turn is recorded in `advisor_turns` all the same, with
status `FAILED` and its scrubbed error: a stream that reconnects and a reload of the conversation both show it
instead of a `404` and a missing turn.

**The advisor's permission modes** ([ADR 0019](adr/0019-full-control-from-the-gui.md) §3,
[ADR 0020](adr/0020-waiting-cards-and-report-publishing.md) §1-§4). `[advisor] permission_mode` is `read` (the
default), `manual`, `auto` or `full`, `[advisor] workspace` is the list of folders the advisor may work in, and
`[advisor] card_expiry` is `10m`, `1h`, `24h` or `never` (the default). All three are Critical settings, written
through `config.set` like every other setting, and `GET /api/v1/settings` carries the advisor's block beside its keys:
`permission_mode`, `workspace`, `permission_modes_offered` (the modes the advisor's installed CLI lists for its own
`--permission-mode` flag), `warnings` (the catalog key of each acting mode's text,
[ADR 0019](adr/0019-full-control-from-the-gui.md) §3.5), `card_expiry`, `card_expiry_choices` and `migrated_from` (the
removed mode the file still names, when it does). A mode the CLI does not list is refused at the preview, and a turn in
one is `409 permission_mode_unsupported`. Claude offers all four as far as its CLI lists them (`manual` and `auto` both
pass the CLI's default permission mode — `default`, or `manual` on a CLI that lists that name instead — and `full` is
`bypassPermissions`); Codex offers `read` and `full` only (`full` is its `danger-full-access` sandbox); every other
backend offers `read` alone. `auto_edits` is gone: a file that still names it is read as `auto`.

Read is today's command, unchanged. An acting turn runs the CLI in a fresh folder of its own inside the data
directory (`<home>/advisor/turns/<turn_id>`, created when the turn starts and removed when it ends, on failure too),
with `--add-dir` for each listed folder and nothing else, `--setting-sources user` (never project or local settings,
hooks or plugins of a listed folder; `--bare` cannot be used because it never reads the owner's OAuth login),
`--strict-mcp-config` with the AGI Maestro server only, `--permission-mode <the CLI's value>`, and
`CLAUDE_CODE_ADDITIONAL_DIRECTORIES_CLAUDE_MD` off in the environment so no listed folder's `CLAUDE.md` loads. A fresh
folder per turn means nothing a turn writes — a `CLAUDE.md` the CLI would load from its own working directory, a build
output, a scratch file — carries into the next one. `--allowedTools` is the read tools and the program's server in
every mode: the program's permission tool decides what else runs in Manual and Auto, and `bypassPermissions` approves
everything in Full. No file tool is ever pre-approved, because a bare `Edit`/`Write` in `--allowedTools` would bypass
both the workspace scoping and the permission tool. Every acting mode carries
`--disallowedTools mcp__agi-maestro__agimaestro_permission_prompt`, Full included, and `manual` and `auto` also carry
`--permission-prompt-tool mcp__agi-maestro__agimaestro_permission_prompt`, so the model can never call it. Codex's
acting command adds `--skip-git-repo-check`, because the turn's working directory is a folder the program made and
never a trusted git repository. Starting an acting turn needs the elevation window or the GUI password (§2.2, §3.4),
and an acting mode with no usable `[advisor] workspace` is `409 workspace_required`: each folder is absolute, exists,
and is never the data directory, a folder inside it or a folder that contains it, the configuration directory (the same
three ways), a filesystem root or the home folder itself. Symlinks are resolved first, so a link to the data directory
is the data directory. The mode and the workspace are decided once, at the turn's start, and handed to the turn: it
never re-reads the configuration while it runs.

**The permission tool** ([ADR 0019](adr/0019-full-control-from-the-gui.md) §3.3) is the MCP tool
`agimaestro_permission_prompt`, with Claude Code's permission-prompt-tool contract: its input is `{tool_name, input,
tool_use_id?}`, and it answers one text content whose JSON is `{"behavior": "allow", "updatedInput": <input>}` or
`{"behavior": "deny", "message": "..."}`. It is offered and callable only by a card-enabled acting turn's own
short-lived token: that turn's token is issued with the `advisor-panel-cards` client kind, and a Read or Full panel
turn — and every Codex turn — carries the plain `advisor-panel` kind, so it never sees the tool and a call with it is
refused with a denial. The tool re-checks on every call that its token is still active, which is the turn's lease: the
token is revoked when the turn ends or is stopped, so a late call is a denial and records no card. The row is
re-checked after it is inserted too, and a row whose turn ended in between is denied and marked, so no card outlives
its turn. It records a row in `advisor_permission_requests` — the turn, the conversation, the tool, the input, the
summary the card shows (the exact command, or the file and the change, never cut silently), a nonce, the status, the
scope, who answered and when, the moment it expires (empty for `card_expiry = "never"`), the locked class Auto matched
(`locked_reason`), the moment its turn ended (`turn_ended_at`), the continuation turn an approval started
(`continuation_turn_id`) and when that turn used it (`consumed_at`) — and waits, polling the database, for the owner's
answer.

**The short wait.** The tool waits two minutes (`CARD_SHORT_WAIT_SECONDS`) and no longer. An answer in that time is
applied at once; after it the tool answers the denial of ADR 0020 §3 — the action was sent to the owner and has not
run, the advisor goes on without it and lists it in its final answer — and the card stays `waiting`. The wait is
recorded (`wait_started_at`, `wait_ended_at`) and added to the turn's deadline, so the time the advisor spent waiting
is not time it could have worked. Only a card that actually waited counts toward the ten, so the requests Auto
allowed at once never spend one of them; after ten waits in one turn a new card answers at once, waits without a
short wait, and records that it never waited. Each wait is clamped to the two minutes and the turn's total to the
ten of them, so a wait whose end was never written cannot push the deadline forward forever. In Manual a tool the
owner already allowed for the rest of the turn is allowed at once and recorded; in Auto a request that is not
locked is allowed at once and recorded with `answered_by = "auto"`, with no card, and a locked one always raises a
card — "for the rest of this turn" never covers a locked action, or one allow would unlock every later locked
action of the turn.

**A waiting card after its turn ended.** A turn that ends marks its waiting cards (`turn_ended_at`) instead of denying
them, and an Engine (re)start marks every waiting card the same way. Allowing one starts a continuation turn in the
same conversation, in the conversation's mode, recorded with the card (`continuation_of` in the turn's document) and
needing no new password; its prompt names the approved action exactly and tells the advisor to check the situation
first, and the permission tool allows that one matching request (the same tool and the same canonical input) once,
without a new card, and consumes the approval — the allow is gated on the consumption, so a second identical
call raises a card instead of reusing it. If the conversation already has a turn running, the continuation turn
starts after it. A card whose short wait ended while its turn still runs is the same case: the tool answered the
CLI with the denial of §3 and stopped polling, so an allow given afterwards starts a continuation turn too. A
conversation whose mode is Read starts none — a Read turn has no tool to run the approved action with — and an allow
that would need one is refused `409 {"error": "continuation_refused", "continuation_refused": "read_mode"}` before the
card is answered: an answer is permanent, so approving an action nothing can run would lose it. The card stays
`waiting`, and the owner answers the same card once the mode acts again. Denying a waiting card of an ended turn
records the answer and starts nothing. Stopping a turn still denies its cards, because stopping is the owner's answer.

**Expiry and the alert.** A card past `[advisor] card_expiry` closes `expired` (`410`), and its action never runs. A
waiting card of an ended turn is the alert `permission_waiting`, whose remedy is the card itself, and it is recorded as
a `PERMISSION_WAITING` notification once, so a webhook the owner set carries it off the machine. Every request and
every answer is an audit event (`ADVISOR_PERMISSION_REQUESTED`, `ADVISOR_PERMISSION_ANSWERED`,
`ADVISOR_PERMISSION_TURN_ENDED`), and a card that expired records the answer event that says it expired, exactly as a
denial does.

## The decisions

The GUI is the one place a human decision is made over HTTP ([ADR 0018](adr/0018-gui.md) §3). Two routes carry it,
and both need a GUI session cookie: the bearer token never reaches them, and a request without a session is `401`.

**Preview, then commit.** `POST /ui/api/decisions/preview` answers what will happen — the items the confirmation
shows, whether the decision is critical, and any warning — plus a `preview_token` and the moment it expires.
`POST /ui/api/decisions/commit` recomputes the preview and compares the token, so a state that moved between the
confirmation and the click is `409 state_changed` instead of a decision on something the owner never saw. The token is
an HMAC over the family, the canonical payload and the canonical preview items, with a per-process random key, valid
ten minutes: it never outlives the Engine that issued it, and a forged one is refused.

**The preview refuses what the commit would.** The preview runs the commit's own eligibility checks — one function
per family, the one the commit path also uses and that writes nothing: `db.decision_refusals` for a batch,
`db.authorize_execution_checks` for an authorization, `execution_approval.resume_blocker` for a resume and
`executor.delivery_preflight` for a delivery — so a decision the commit would refuse is refused before the password is
asked. The answer is `400 {"error": "invalid",
"message", "items": [{"finding_id", "reason"}]}`: `items` lists every refused item, each with the commit path's own
reason (an `APPLY` on a finding that is not execution-eligible, a finding that is not the run's, a run that is not
`READY_FOR_REVIEW`, a finding whose verification lineage does not match the run's completed verification), and
`message` is the first reason, with the count when more than one item is refused. A refusal about the run itself — a
run that is not ready for review, a snapshot that went stale, an execution that is not resumable, another execution
holding the project's dedupe key — answers `message` alone, and so does a family with a single target
(`findings.unmerge`, `learning.undo`): an unknown finding, a finding that is not a merge, an unknown rule and a rule
that is already undone are all `invalid` at preview. `execution.authorize` answers `message` alone too when nothing
has an active `APPLY` decision.

**The password.** A critical family — an `APPLY` in a batch, `execution.authorize`, `execution.resume`,
`delivery.start`, and every routing, rubric, suppression and learning family — needs the GUI password in the commit
body: without it the answer is `401 password_required`, and a wrong one is
`403 wrong_password` with the attempts left. A wrong password counts toward the same persisted counter as sign-in —
five lock the GUI for fifteen minutes and raise `GUI_LOCKED` — and while the lock is on every commit of every family
is `423 locked` with the time it ends. The password is checked before the token, so a wrong one is always counted.

**The families of this part.** The third column is the family's class ([ADR 0019](adr/0019-full-control-from-the-gui.md)
§2.1): `critical` where it says yes, `routine` where it says no. The preview answers it as `class`, and `critical` is
`class != "routine"`.

| `family` | `payload` | critical | runs |
|---|---|---|---|
| `findings.decide` | `{"run_id", "decisions": [{"finding_id", "decision": "APPLY"/"DEFER"/"DISMISS"/"SKIP", "note"?}]}`, 1-200 items, a `DISMISS` with a note of 3-500 characters | yes when any item is `APPLY` | `db.save_decisions`, the function `agimaestro save-decisions` and `agimaestro_save_decisions` run, with `channel = "gui"` and `decided_by` the operating-system user |
| `findings.unmerge` | `{"finding_id"}` | no | `finding_merge.unmerge_finding`, as `agimaestro findings unmerge` |
| `learning.undo` | `{"rule_id"}` | no | `learning.undo_rule`, as `agimaestro learning undo` |
| `execution.authorize` | `{"project_key", "run_id"?}`; a missing `run_id` is the latest report waiting for review, as the terminal resolves it | yes | `db.authorize_execution` with `expected_finding_ids` the previewed ids, `authorized_by` the operating-system user, the terminal's 24-hour TTL and its confirmation constant; the answer is the terminal's, without `approval_token`, plus `next_step` |
| `execution.resume` | `{"exec_id"}` | yes | `execution_approval.resume_execution`, exactly `agimaestro approve --exec`: a new approval bound to the execution, and the job that carries it requeued or the one that resumes it enqueued |
| `project.settings` | `{"project_key", "changes": {...}, "confirm_public"?}`, where `changes` takes exactly the keys `project-settings set` takes — `approval_mode`, `delivery_mode`, `test_command` (a command line, split by `project_settings.parse_test_command`, the terminal's own splitter; an already-split list of arguments is accepted too, which is what a proposal's stored payload carries), `clear_test_command`, `test_timeout_seconds`, `test_isolation`, `test_image`, `allow_reserve_models`, `fix_mode`, `audit_profile`, `report_publish`, `report_publish_path`, `report_publish_branch` — and at least one of them; `confirm_public` is the second, explicit confirmation ADR 0020 §6 asks for when the change publishes reports into a public repository | yes | `project_settings.set_settings`, the function `agimaestro project-settings set` runs, after `project_settings.validate_changes` — the same validation `set_settings` itself runs — accepted every value without writing anything; the answer is the project's settings as they now read, plus `decided_by`. A change that leaves `report_publish` on names the repository's remote and its visibility (`report_publish.repository_facts`, the computer's own `gh repo view <owner/repo> --json visibility`), and a public repository — or one whose visibility cannot be read — carries the warning and a `confirmation` item naming `confirm_public`; the commit is refused without it |
| `config.set` | `{"key", "value"}`: `key` is one of the `gui_settings` allow-list, `value` is checked against that setting's type, bounds and choices | yes | `config_edit.set_key`: one key of one table of `config.toml`, with every other line and comment kept, the file's line endings and permissions kept, and the new text read back with `paths.load_config` and the program's own loader for that table before the file is replaced; the answer is the setting as the program now reads it (`key`, `value`, `source`, `applies`) plus `decided_by` |
| `config.reset` | `{"key"}`: one of the `gui_settings` allow-list | yes | `config_edit.reset_key`: the key is removed so the built-in default applies again, with the same read-back check; a key the file does not set changes nothing and does not create the file |
| `upkeep.undo` | `{"action_id"}`: the journal row to return | no | `upkeep.undo.undo`: the operation the row carries puts the old value back (a moved repository's path, a tuned setting), and the row becomes `UNDONE`, which keeps that repair from returning for the same subject |
| `upkeep.run` | `{}` | no | One `upkeep` job queued now (the dedupe key `upkeep`), with the Engine started when nothing runs: exactly `agimaestro upkeep run` |
| `update.check` | `{}` | no | `updates.check`: one question to the origin the program was installed from, and nothing else — no download and no change |
| `update.install` | `{}` | yes | `updates.start_update`: the helper installs the version the origin offers, after a verified database backup, and the previous version is installed again when the new Engine does not answer. The confirmation warns that the Engine and the GUI stop for about a minute. Under a systemd unit the helper is started through `systemd-run --user --collect --quiet`, so the unit's exit does not kill it; without `systemd-run` the family answers `400` naming `agimaestro update` |
| `config.set_table` | `{"table", "value"}`: `table` is a `list` or `map` group of `GET /api/v1/settings`, and `value` is the whole table as that document shows it — a list of items for `[[rubrics]]`, `[[benchmarks]]` and `[[ui_flows]]`, a mapping of entry name to entry for `[profiles.<name>]`, `[backends.<name>]`, `[budget.<kind>.<pool>]` and `[quota.reserve.<pool>]` | yes | `config_edit.set_table`: one whole table family of `config.toml` replaced — every header of the family and its keys, and nothing else — with every other line and comment kept, the file's line endings and permissions kept, and the new text read back with `paths.load_config` and the program's own loader for that table before the file is replaced; an empty value removes the family. The answer is the table as `GET /api/v1/settings` now shows it, plus `decided_by` |
| `schedule.set` | `{"schedule_id", "cron", "enable"?}` | yes | `schedules.set_cron`, exactly `agimaestro schedule set` (`enable: true`, what the GUI sends when a frequency is chosen for a schedule that is off, switches it on in the same decision): the cron is validated (a bad one, or one that can never fire, is `400 invalid` at preview), the schedule is marked user-owned and a project's `schedule_cron` follows; the answer is `schedules.schedule_document` plus `decided_by` |
| `schedule.enable` / `schedule.disable` | `{"schedule_id"}` | yes | `schedules.set_enabled`, exactly `agimaestro schedule enable|disable`: the switch is stored and the schedule is marked user-owned, so the sync never undoes it; enabling one whose next run is in the past moves it forward |
| `project.register` | `{"key"?, "path", "name"?, "cron"?, "schedule_enabled"?}` | yes | `cli.register_project`, exactly `agimaestro register`: the key is slugged (without one the folder's own name is used, made unique against the registered projects), the path must exist and be inside a Git repository (the repository root is what is stored), the cron is validated, and `schedule_enabled: false` registers the project with its audit schedule switched off (`register --no-schedule`); left out, a new project's schedule is on and a registered one's keeps its switch. A key that belongs to another repository, and a repository already registered under another key, are `400 invalid` naming the key in question. The project's audit schedule row is written at once. The preview runs the same checks through `cli.register_preview`, the function `register_project` itself calls, so the two surfaces cannot disagree; its schedule item carries `cron` and the words of `cron.describe`. The answer is the document `register --json` prints, plus `decided_by` |
| `project.remove` | `{"project_key"}` | yes | `cli.disable_project`: the terminal has no command that removes a project, so this family disables one — the row keeps its runs, its findings and its reports, and the Engine refuses to run its audit while `enabled` is 0. Registering the key again re-enables it |
| `apply_policy.set` | `{"project_key"?, "enable"?, "disable"?, "max_findings"?, "max_changed_files"?, "max_per_day"?, "severities"?, "categories_allow"?, "categories_deny"?, "checks_allow"?, "checks_deny"?, "evidence_classes"?, "paths_allow"?, "paths_deny"?, "allow_single_model"?, "require_cross_model"?, "require_family_independence"?, "allow_line_independence"?, "expires_in_days"?, "no_expiry"?}` — the flags `agimaestro apply-policy set` takes, at least one; `project_key` is a registered project or `*` | yes | `apply_policy.merge_changes` (the function the command itself runs) and `apply_policy.set_policy`, with the `APPLY_POLICY_SET` event. A pair the command's parser makes mutually exclusive is `400 invalid`, and so is a value `validate_policy` refuses |
| `apply_policy.remove` | `{"project_key"?}`: a registered project or `*` (the default) | yes | `apply_policy.remove_policy`, with the `APPLY_POLICY_REMOVED` event; a key with no stored policy is not an error — the preview says so and the answer is `removed: false` |
| `advisor.set` | `{"backend", "model"?,"weekly_report"?}` | yes | `advisor_settings.write_advisor_table`, exactly `agimaestro advisor set`, after the terminal's own candidate check (`advisor.advisor_rejection`): a backend that is not installed, not logged in or offering no model is `400 invalid` with the same sentence. The answer is the `[advisor]` table as the file now reads it, plus `decided_by` |
| `routing.proposal.approve` | `{"version_id"}`: a routing-table version that is still `PROPOSED` | yes | `model_routing_proposals.approve_proposal`, as `agimaestro models proposal approve`: the table is re-validated against the current snapshot and policy, the previous `ACTIVE` table is superseded and the approval is recorded in `audit_events` |
| `routing.proposal.reject` | `{"version_id", "note"?}`: a version that is still `PROPOSED`; the note is at most 500 characters | yes | `model_routing_proposals.reject_proposal`, as `agimaestro models proposal reject` |
| `routing.restore` | `{"version_id"}`: a `SUPERSEDED` table that was really approved (`decided_at` set) | yes | `model_routing_proposals.restore_version`, as `agimaestro models restore`: a new `ACTIVE` version carrying the restored table, the pending proposal withdrawn and the previous table superseded |
| `routing.deactivate` | `{}` | yes | `model_routing_proposals.deactivate_table`, as `agimaestro models deactivate`: no active table is left, so audits stop until the model routing is set up again or a proposal is approved. With no active table the answer is `ALREADY_INACTIVE` and the preview says so |
| `routing.auto_approve` | `{"state": "on"\|"off"}` | yes | `model_routing_proposals.set_auto_approve`, as `agimaestro models auto-approve on\|off`; the answer is the summary the command prints |
| `rubrics.approve` | `{"project_key"}`: a registered project whose `.agimaestro.toml` can be approved now | yes | `rubrics.approve`, as `agimaestro rubrics approve`: the file's sha256 is stored on the project, so the repository's rubrics, `enable_checks`, benchmarks and UI flows are used only while the file still matches |
| `rubrics.revoke` | `{"project_key"}` | yes | `rubrics.revoke`, as `agimaestro rubrics revoke`: the stored hash is cleared and the file is not used until it is approved again |
| `suppressions.approve` | `{"project_key"}`: a registered project with at least one approvable suppression file | yes | `repo_suppressions.approve`, as `agimaestro suppressions approve`: the hash over the set of approvable files is stored on the project |
| `suppressions.revoke` | `{"project_key"}` | yes | `repo_suppressions.revoke`, as `agimaestro suppressions revoke` |
| `learning.disable` | `{"project_key"?}`: without one the switch is global, with one it is that project's | yes | `learning.disable` with `enabled = false`, as `agimaestro learning disable`: the switch is stored in `app_settings` and the change is recorded in `audit_events` |
| `learning.enable` | `{"project_key"?}` | yes | `learning.disable` with `enabled = true`, as `agimaestro learning enable` |
| `delivery.start` | `{"project_key", "exec_id"}`: an execution `COMPLETED` or `PARTIAL` that has no review branch yet, in a project whose `delivery_mode` is `pull_request` or `auto_merge` | yes | `executor.deliver_finalized_execution`, exactly `agimaestro execute-approved --project <key> --deliver-exec <exec_id>`: the review branch is created, the project's tests run on it, the worktree is dropped and the `delivery` job is queued with the trigger `gui`; the answer is the delivery state (`status`, `mode`, `trigger`, `job_id`, `merge_blockers`, `queued_at`, `pr_number`, `pr_url`, `reason`, `hint`, and `log` as the log file's name only), plus the branch, the commit and the verified finding ids |

**The routing, repository and learning families.** `routing.proposal.approve`, `routing.proposal.reject`,
`routing.restore`, `routing.deactivate` and `routing.auto_approve` are `agimaestro models ...` in the GUI: the preview
reads the same stored `routing_table_versions` row the terminal's decision reads, so the confirmation names the same
table and the same tier changes (`role/tier → model before/after`, the `changes` `agimaestro models proposal show`
lists), and the commit is `model_routing_proposals`' own function. A version that is not in the state its decision
requires — a proposal that is not `PROPOSED`, a restore of a table that is not `SUPERSEDED` or was never approved — is
`400 invalid` at preview, before the password is asked. `routing.deactivate` with no active table is not an error: the
preview says there is nothing to deactivate and the commit answers `ALREADY_INACTIVE`, exactly as the command does. A
payload key the family does not take is `400 invalid` too: `routing.deactivate` takes no key and
`routing.auto_approve` takes `state`, so a client that sends anything else is refused instead of having it silently
dropped.

`rubrics.approve`, `rubrics.revoke`, `suppressions.approve` and `suppressions.revoke` are `agimaestro rubrics ...` and
`agimaestro suppressions ...` in the GUI, and their preview is the function the terminal command shows its confirmation
from (`rubrics.approval_preview`, `repo_suppressions.approval_preview`). ADR 0018 §3 asks the confirmation to show the
exact content or diff being approved, escaped as repository text, and its hash, so the preview's items carry the file
(or the set of files) with the sha256 the approval will pin, then every entry with its text as data — a rubric's id,
the checks it adds to and its text; an `enable_checks` entry; a benchmark's argv; a UI flow's steps; a suppression
entry as `file:rule:line`, a `.semgrepignore` pattern or a ruff `glob: code` — and the refused entries as `warnings`.
The hash is one of the items, so the preview token covers it: a file that changes between the confirmation and the
click recomputes to other items and the commit is `409 state_changed`, even when the change is a comment the entries do
not show. Nothing in the preview is interpreted: a rule's text is returned as data, exactly as the file holds it, and a
client that shows it must treat it the same way.

`learning.disable` and `learning.enable` are `agimaestro learning disable` and `agimaestro learning enable` in the GUI,
with the scope the terminal takes: no `project_key` is every project, one is that project's. The preview shows the
switch before and after and the scope, and the commit is `learning.disable` with `enabled` false or true, so the row is
the one the terminal writes and the event records the operating-system user as its actor.

The commit is the terminal command's own code path, never a reimplementation, so a decision made in the GUI is the
same record as the terminal's: the same `decisions` row, the same finding history, the same event, with
`channel = "gui"` (ADR 0016 §5's channels gain it, and learning counts it exactly as it counts `terminal`). The
advisor guard the terminal path applies is applied the same way: a process running as the advisor
(`AGI_MAESTRO_ROLE=advisor`) is refused. A refusal the terminal path raises (an `APPLY` on an unverified finding, a
run that is not `READY_FOR_REVIEW`) is `400 {"error": "invalid", "message"}` with the same reason — and, for a batch,
the `items` the preview lists — and nothing is written.

**Authorizing an execution.** `execution.authorize` previews the findings with an active `APPLY` decision for the
run — the same list `agimaestro approve` shows, from `execution_approval.authorization_preview` — with the evidence
anomaly and the single-model warnings in the terminal's own words, and `400 invalid` when nothing has an active
`APPLY` decision. Its commit calls `db.authorize_execution` with `expected_finding_ids` the ids the confirmation
showed, `authorized_by` the operating-system user, the terminal's 24-hour TTL and its
`AUTHORIZE_ISOLATED_WORKTREE_EXECUTION` confirmation, so a decision that changed between the preview and the click is
refused. The answer is the terminal's, without `approval_token` — the token is never returned to a client — plus
`next_step`: the coding agent starts the approved fix with `agimaestro_start_execution`, and the approval is valid
until `expires_at`. `execution.resume` previews the remaining findings of an interrupted execution and commits
`agimaestro approve --exec`'s path: a new approval bound to that `exec_id`, and the job that carries it requeued, or
the `execution` job that resumes it enqueued when no job holds it, with the trigger `gui`. An execution that is not
active, that has no remaining finding, or that another execution's job holds the project for (`ResumeBlocked`) is
`400 invalid` at preview.

**Starting a delivery.** `delivery.start` is `agimaestro execute-approved --deliver-exec` in the GUI: the review
branch of an execution finalized without one is created, the project's tests run on it, the isolated worktree is
dropped and the `delivery` job is queued (ADR 0012 §10, ADR 0015 §3). The preview names the execution with its run,
the branch the delivery creates and the commit it carries, the project's delivery mode, the merge blockers
`auto_delivery.merge_blockers` computes and the findings the branch fixes, and its warnings say plainly that the
branch is pushed to the project's remote and that `auto_merge` merges the pull request when every gate passes and
nothing blocks. Everything `deliver_finalized_execution` refuses is `400 invalid` at preview, through the one check
function the terminal path also calls (`executor.delivery_preflight`): an unknown execution, one that is not
`COMPLETED` or `PARTIAL`, one that already has its review branch, one a `delivery` job still holds, one that recorded
no `VERIFIED` finding, a worktree that is gone, dirty or has no commit on top of the base, a repository whose `HEAD`
moved past the execution's base commit, and a verified finding that is not `RESOLVED` or has no
`VERIFIED_IN_ISOLATED_WORKTREE` history row. A project whose mode is `local` has no delivery to start — the finalize
path leaves the branch in the repository and nothing is pushed — so it is `400 invalid` with `queue_delivery`'s own
message (`Unknown delivery mode 'local'.`). The commit is `executor.deliver_finalized_execution` with the trigger
`gui`, which the delivery state records, and the answer is that state: the job id, the status, the merge blockers and
the log's file name, never a path and never a token.

**The settings.** `project.settings` is `agimaestro project-settings set` in the GUI: the preview shows one item per
changed key with the value the project holds now and the value the commit writes, and a value the terminal would
refuse — an unknown key, an `approval_mode` that is not `simple` or `strict`, a `test_timeout_seconds` outside
30-7200, a `test_image` that is not a Docker image reference, an `audit_profile` the catalog does not have, a
`report_publish_path` that is not a relative POSIX path inside the repository, a `report_publish_branch` that is not a
valid git branch name — is `400 invalid` at preview, before the password is asked. `test_command` is a command line,
split by the same function the terminal uses, and `clear_test_command` is shown as a change to `test_command`; naming
both is refused, because a confirmation cannot promise two values for one setting. The commit is
`project_settings.set_settings`, so the row is the one the terminal writes, and the answer carries `decided_by`.

**Publishing reports** (ADR 0020 §6). A change that leaves `report_publish` on adds two items to the preview — the
repository's remote and its visibility — read with the computer's own `gh` (`report_publish.repository_facts`), and
the answer is the plan the commit reuses, so the `gh` call is made once per confirmation. A public repository, and one
whose visibility cannot be read (no `gh`, no login, no remote), carries a warning and a `confirmation` item whose `id`
is `confirm_public`: the GUI renders it as the second, explicit confirmation, and the commit is `400 invalid` without
`confirm_public: true`. A repository with no `origin` remote has nowhere to publish to, so preview and commit are
`400 invalid`. The setting is read when a run finishes, so turning it on later publishes only the runs that
finish after that; the `report_publish` Engine job then writes `<path>/<run_id>/review-report.md`,
`<path>/<run_id>/findings.json` and an updated `<path>/README.md` (`<path>/AGI-MAESTRO-REPORTS.md` where the
project has a `README.md` of its own) on `origin/<branch>`, redacted, with git's plumbing
and without force, so the owner's working tree, index and `HEAD` are never touched. A push that fails parks the job
with the reason and raises the `report_publish_failed` alert; the next run's job publishes every unpublished run. A
run whose own files cannot be published is parked alone, and the others are still published.

`config.set` and `config.reset` are the configuration's two decisions, and the allow-list of `GET /api/v1/settings` is
their bound (ADR 0018 §2): a key it does not name — a credential, a path, a network endpoint, or any other key of
`config.toml` — is `400 invalid`, and so is a value of the wrong type or outside the setting's bounds or choices. The
preview shows the key with the value it has now and where that value comes from (`source: default` or `source:
config`), and the value the commit writes (or, for a reset, the built-in default it restores). A change the program
reads only at its next start carries a warning: `applies` is `engine_restart` for `engine.max_jobs` and
`engine.api` (the Engine keeps what it read when it started), `immediate` for `tray.enabled` (the running Engine
follows it) and `next_job` for every other allow-listed setting, which the program reads each time it uses it. The commit is `config_edit`, which rewrites one key of one table of `config.toml` and keeps every
other line and comment, the file's line endings and its permissions; it reads the new text back with
`paths.load_config` and runs the program's own loader for that table before it replaces the file, so a file the
program cannot read is never written and a rewrite that would change another key is refused. A `config.toml` the
program cannot read is `400 invalid` at preview too, because the effective value cannot be read. The value is
also run through the program's own loader for the table on the configuration the write would produce, so a value
the program would refuse — `advisor.model` without `advisor.backend`, a `policy.deny_models` entry that is not a
`backend:model` ref — is `400 invalid` at preview with the loader's own message.

`config.set_table` is the same decision for a table that is not a list of scalar keys: an array of tables
(`[[rubrics]]`, `[[benchmarks]]`, `[[ui_flows]]`) or a family of dotted tables (`[profiles.<name>]`,
`[backends.<name>]`, `[budget.<kind>.<pool>]`, `[quota.reserve.<pool>]`). Its `value` is the table exactly as
`GET /api/v1/settings` shows it, so what the screen reads is what it writes, and the preview shows one item per
entry with the entry the file holds now and the entry the commit writes. The commit is `config_edit.set_table`,
which replaces every header of the family and its keys and nothing else — the comments above the family, the
other tables and the file's line endings stay — and reads the new text back with `paths.load_config` and the
program's own loader for that table. An entry the program refuses without refusing the table (a rubric whose
`id` is not a valid id, a benchmark whose `argv` carries a shell) is `400 invalid` here, so the owner never
stores an entry the program would drop.

`schedule.set`, `schedule.enable`, `schedule.disable`, `project.register`, `project.remove`, `apply_policy.set`,
`apply_policy.remove` and `advisor.set` are the terminal's own commands in the GUI (ADR 0019 §2.3): each preview
shows the value before and after — the cron with both English descriptions, the switch, the project and its
audit schedule, the policy's changed fields, the advisor's backend, model and weekly report — and each commit
runs the function the command runs (`schedules.set_cron`, `schedules.set_enabled`, `cli.register_project`,
`cli.disable_project`, `apply_policy.merge_changes` with `set_policy` or `remove_policy`, and
`advisor_settings.write_advisor_table`), so the rows and the file are the terminal's. `project.remove` disables
the project because the terminal has no command that removes one; `apply_policy.remove` with no `project_key`
removes the default policy of all projects (`*`), as the command's `--project '*'` does.

**The advisor's cards.** The MCP tool `agimaestro_propose_decision` stores a proposal in `decision_proposals`: the
family, the canonical payload, the canonical preview's hash, the rationale, the panel conversation it was proposed in
and its status. `GET /ui/api/advisor/proposals` lists them, newest first, with `stale` true for a pending card whose
state moved. Confirming a card is the same two routes as any other decision: the client previews the proposal's
family and payload, shows the same confirmation, and commits with `proposal_id`; a successful commit marks the card
`confirmed`. A card expires twenty-four hours after it was made, and an expired one answers `expired`. A proposal
decides nothing by itself: the advisor never reaches a decision route.

## The operations

The operation framework of [ADR 0019](adr/0019-full-control-from-the-gui.md) §2 is the same registry, the same
mechanics and the same answers under two more routes: `POST /ui/api/ops/preview` and `POST /ui/api/ops/commit`. The
decision routes stay as their aliases, so a client that already speaks `/ui/api/decisions/...` keeps working, and a
family is reachable from either. Both need a GUI session cookie; the bearer token reaches neither, and a request
without a session is `401`.

**The class decides what is asked.** Every family carries a `class` in the preview's answer: `routine`, `critical` or
`offmachine`. A `routine` family commits with the session alone — the confirmation is the owner's click. A `critical`
or `offmachine` one also needs the GUI password in the commit body, exactly as the decisions of ADR 0018 §3 do, and
`critical` stays `class != "routine"` for the GUI that reads it. `offmachine` is the class of the downloads, installs,
registrations and off-machine sends of ADR 0019 §2.1: `tools.pull`, `embeddings.set`, `engine.install`,
`engine.uninstall`, `mcp.register` and `mcp.revoke` are the ones of part 6a, `context.set`, `context.remove`,
`context.check`, `runtime.add`, `runtime.remove`, `runtime.exposure` and `bench.run` the ones of part 6b, which start
the repository's own code or configure what is read from it, and `report.upload`, `advisories.export`,
`notify.webhook_set`, `notify.webhook_remove` and `engine.rotate_token` the ones of part 6c, which send data off the
machine or replace a credential. Each of them is `offmachine`.

**The elevation window.** A correct GUI password — at sign-in, at a `critical`/`offmachine` commit, or at
`POST /ui/api/elevate` — opens ten minutes for that session, and `GET /ui/api/state` answers `elevated_until`. The
window is for the advisor's permission cards and acting turns; it never skips the password of a
`critical` or `offmachine` operation, which asks every time. Sign-out, the lock of ADR 0018 §3 and the end of the
session close it, and a wrong password at `elevate` counts toward the same persisted lock as sign-in.

**The Routine families of this part.** Each runs the terminal command's own code path, and its preview says exactly
what that path will do.

| `family` | `payload` | runs |
|---|---|---|
| `audit.start` | `{"project_key", "profile"?, "force"?, "replace_pending_report"?}`: a registered, enabled project and a profile the catalog resolves | `audit_launcher.start_audit_now`, exactly `POST /api/v1/jobs` and the MCP tool `agimaestro_audit_now`, with the trigger `api` — so it counts toward the same daily limit and answers the same guards (`ALREADY_RUNNING`, `AUDIT_WAITING_FOR_USER`, `REPORT_WAITING_FOR_REVIEW`, `NO_CHANGES`, `DAILY_LIMIT_REACHED`, `FIX_IN_PROGRESS`, `REPORT_IN_USE`, `VERIFICATION_PARKED`). The preview names the project, the profile that will apply and, when `replace_pending_report` replaces a report that waits for review, that run |
| `schedule.run_now` | `{"schedule_id"}`: a schedule the Engine keeps in sync | `schedules.run_now_document`, exactly `agimaestro schedule run-now`: the job is enqueued now, the schedule's next occurrence is not moved, and the answer is `STARTED` with the job and a `hint` when the Engine did not start. The preview names the schedule, its cron, its next run and whether the queue already holds its job |
| `jobs.cancel` | `{"job_id"}` | `jobs.cancel`, exactly `agimaestro jobs cancel`: a job with no child is cancelled here, a running one gets a cancellation request, and its kind closes what the job owned. The preview names the job, its state and what cancelling it does |
| `jobs.resume` | `{"job_id"}`: a job that is `NEEDS_ATTENTION` | `jobs.resume`, exactly `agimaestro jobs resume`: the checks of `jobs.resume_preview` (the job waits for the user, and an execution past its 24-hour window names `approve --exec`), then `jobs.requeue`. A job that is not `NEEDS_ATTENTION` is `400 invalid` at preview. The preview names the reason the job waits and the command it asks for |
| `verification.recover` | `{"project_key", "run_id", "action", "conversation_id"?, "candidate_id"?}`: `action` is one of `attach-conversation`, `requeue`, `archive-unverifiable`, `archive-run` (`verification.RECOVERY_ACTIONS`, the command's own list), and `attach-conversation` needs a valid `conversation_id` | `verification.recover_verification_job`, exactly `agimaestro recover-verification`. The preview names the run, its verification run and its dispatch-queue row with the attempts and the last error, and what the action does to them |
| `maintenance.backup` | `{}` | `db.backup_and_verify`, exactly `agimaestro backup`: a consistent online copy in `backups/database`, checked by a test restore. The preview names the database, its size and where the verified copy goes |
| `maintenance.integrity_check` | `{}` | `db.check_database_integrity`, exactly `agimaestro integrity-check`: `PRAGMA integrity_check` and `PRAGMA foreign_key_check`. The check writes nothing, so the preview runs it and answers what it found |
| `maintenance.prune` | `{"dry_run": bool}` | `maintenance.prune`, exactly `agimaestro maintenance prune`: the `[retention]` limits are applied, or listed with `dry_run`. The preview is the command's own dry run, one item per category with its count and its bytes |
| `notify.test` | `{}` | `notifications.send_test_document`, exactly `agimaestro notify test`: one test through every channel `[notifications]` enables. The preview names them, and the webhook by its scheme and host only — never its path or its query (ADR 0019 §2.4) |
| `gui.logout_all` | `{}` | `gui_auth.logout_all`, exactly `agimaestro gui --logout-all`: the epoch is one higher, so every session ends at its next request. This browser gets a fresh cookie, as a password change gives it one, and the answer carries it in `Set-Cookie` |

**What a Routine family does not do.** It writes nothing at the preview: the preview reads the state the command
would read and answers what it would do. A family whose state the seed does not have — an unknown job, a schedule that
does not exist yet, a run without a verification — is `400 invalid` at preview, with the command's own message.

**The quota-spending model operations and the Engine's control.** Every family of this part is `critical`, so each
asks for the GUI password, and each preview lists exactly what the operation will spend — the models, the calls each
one makes, the quota pool each one draws from and the budget scope — from the program's own plans
(`model_ops.sync_plan`, `measure_plan`, `probe_plan`, `research_plan`, `evidence_plan`), never from a live CLI: the
catalogue listing is named, not run, and the quota is the last reading the program recorded
(`model_quota.latest_reading`). A command that runs in the foreground in the terminal runs here as an Engine job, never
inside the request, so the commit answers the job's id and its log.

| `family` | `payload` | runs |
|---|---|---|
| `models.sync` | `{"probe"?: bool, "measure"?: bool}` | `agimaestro models sync` with those flags, as a `model_task` job. The preview names the one `agy models` process and, with `probe`/`measure`, the models and the calls of those steps |
| `models.measure` | `{"models"?: [refs]}` (default: the measurement plan's models) | `agimaestro models measure`, as a `model_task` job. The preview names each model and its two calls (FIND + VERIFY), the quota pool each spends and the budget scope |
| `models.probe` | `{"models"?: [refs]}` | `agimaestro models probe`, as a `model_task` job. The preview names the models and the fixture count per model |
| `models.research` | `{"lines"?: [model lines]}` | `agimaestro models research` for the lines the confirmation names, as a `model_task` job. The preview names the lines and the model doing the research, and says the results are untrusted evidence; the job researches exactly those lines (every policy-allowed line when none is named, which is what the terminal command researches) |
| `models.evidence` | `{}` | `agimaestro models evidence` (collect), as a `model_task` job. The preview names the published benchmark sources it reads through the program's own fetcher |
| `models.setup` | `{}` | `agimaestro models setup`'s own background path: the `model_measure` job (`dedupe_key = "models:measure"`), with the trigger `gui`. The preview names its steps (index, review, propose) and says the proposal waits for approval |
| `models.propose` | `{}` | `agimaestro models propose`, as a `model_task` job. The preview says a proposal is stored and waits for `routing.proposal.approve` |
| `models.review` | `{}` | `agimaestro models review`, as a `model_task` job. Runs one advisor turn (about 5,000 tokens; no probe or gate call), then builds a new routing-table proposal |
| `models.dispatch` | `{"task_type": one of `TaskType`, "prompt": str (1-20 000 characters), "severity"?: one of `CRITICAL`/`HIGH`/`MEDIUM`/`LOW`/`INFO` (default `MEDIUM`), "intent"?: one of `PRELIMINARY_ANALYSIS`/`ROUTINE_VERIFICATION`/`REQUIRED_CRITICAL_VERIFICATION` (default `ROUTINE_VERIFICATION`), "escalate"?: bool, "escalate_reason"?: str (required with `escalate`, refused without it), "timeout_seconds"?: int 10-1800 (default 120), "project_key"?: a registered project}` | `agimaestro model-dispatch`, as a `model_dispatch` job: the job calls `cli.dispatch_routed_task` with the payload and keeps the status, the model, the answer and the usage as its result and its log. The GUI names no `cwd`: a `project_key` makes the dispatch run in that project's registered path, and no project makes it run in no repository (the dispatcher's own default). The preview calls no model: it names the routing decision the program's own router makes (`model_policy.route_model`) — the model, the backend, the tier, the reason and whether the budget would refuse it (`budget.preview`, which records nothing) — the timeout, the project and the prompt's length, with its first 200 characters and never the whole text in an event or an audit record |
| `remediations.replan` | `{"project_key", "run_id"}` | `agimaestro replan-remediations`, as a `remediation_replan` job. The preview names the rejected fixes it replans and the models it may use — the planner, and the reviewer on another model line |
| `execution.start` | `{"project_key", "run_id"?}` | `agimaestro execute-approved --background` with the approval `resolve_execution_approval` resolves, through `executor.start_approved_execution`, with the trigger `gui`. The preview names the approval, its findings, the fix mode and the job; the answer never carries the approval token |
| `engine.restart` | `{}` | `engine.runner.restart_engine`: the `engine.restart` request, and whatever starts the Engine again — nothing under systemd/launchd, where the Engine exits 75 and the manager restarts the unit, or the detached helper (`agimaestro _restart`) otherwise, which waits for this Engine to stop and runs `engine start`. The preview reads `engine.json`: it says that running jobs keep their leases and resume and that every session ends, and with no Engine running it says so (the restart starts it at once) |
| `engine.stop` | `{}` | `engine.runner.stop_engine` without waiting, so the answer reaches the browser before the Engine stops. The preview reads `engine.json`: it says the GUI stops with it and comes back only from the desktop shortcut or the terminal, and with no Engine running it is `400 invalid` |

**What a family of this part refuses.** The preview runs the command's own pre-flight, so a CLI that is not installed
(`agy executable not found.`), a catalogue with nothing to measure or probe, a catalogue with no policy-allowed model,
a run with nothing to replan, a run of another project, a missing routing table, an approval that cannot start an
execution and a stop with no Engine running are all `400 invalid` before the password is asked. `execution.start` also
pins the approval's id and run in its canonical payload, so an approval that moved between the confirmation and the
click is `409 state_changed`. `models.dispatch` refuses a key it does not take (there is no `cwd` from the GUI), a
missing or oversized prompt, a task type, severity or intent the router does not know, an escalation without its
reason (and a reason without the escalation), a timeout outside 10-1800 and a project that is not registered; a
routing decision that moved between the preview and the commit is `409 state_changed`, because the decision is one of
the preview's items.

**The Off-machine and install families of part 6a.** `tools pull`, `embeddings set`, `engine install`/`uninstall` and
`mcp register`/`revoke` are human-only in the terminal — an interactive terminal plus a typed confirmation. The GUI's
confirmation plus the GUI password replaces that gate for the GUI path only (ADR 0019 §2.1); the terminal keeps its
gate. Each family runs the function the command runs after its own confirmation, so the effect is the terminal's, and
each preview names exactly what the confirmation must name.

| `family` | `payload` | runs |
|---|---|---|
| `tools.pull` | `{"tools"?: [names], "assets"?: bool}`: an empty list is the command's own selection (every non-optional entry), and `assets` defaults to `true`, which is what the terminal's plain pull does | `cli.tools_pull_plan` and `cli.pull_tool_images`, exactly `agimaestro tools pull`, as a `tools_pull` Engine job (`dedupe_key = "tools_pull"`), so the request answers the job's id and its log. The preview names every image to download — its registry, its `approx_size_mb` and its pinned digest — every pinned asset — its URL, its exact `size` and its SHA-256 — and every image that is already present and is skipped, from the pinned catalogue (`tools.json`), never from a live registry. The total it warns about counts the images and, only with `assets: true`, the pinned assets |
| `embeddings.set` | `{"provider": "local"\|"deterministic"\|"remote", "model"?: "name:tag"}`: a model the pinned registry knows, and only for `local`; `remote` takes no model and is refused when no provider is configured | `cli.apply_embedding_choice`, exactly `agimaestro embeddings set`: `deterministic` records the choice and downloads nothing; `local` installs the runtime when none is present, pulls the model when it is not already installed and verified, verifies its manifest digest and records the verified model as `name:tag@digest`. The preview names the provider and, for `local`, the Ollama model it pulls if missing — its name, its size and the Ollama registry — or that it uses an installed one, with the terminal's own consent lines (`local_models.consent_lines`); a model that is installed and verified is not pulled again, so "nothing is downloaded" is true |
| `embeddings.provider_set` | `{"name", "preset", "model"?, "base_url"?, "account"?, "daily_limit"?, "key"}`: the preset fills the address and the model, `custom` needs both, and the key is the payload's secret | `remote_embeddings.write_key`, `write_record` and `record_interchangeability`, then the choice `remote` and the `embeddings_reembed` job. The preview embeds two fixed probe texts and names the vector's size, the time the call took and what one audit would send (the texts, their redacted length, the requests and a rough token count against the daily limit); when the remote model's family is the local pinned model's family it also embeds the 20 calibration texts with both and records `interchangeable` only when every cosine is at least 0.99. Nothing is stored before the commit, and the key is in no answer |
| `embeddings.provider_remove` | `{}` | `remote_embeddings.remove_key` and `remove_record`, and the choice returns to `local`. The preview names the provider, the key file deleted and the choice before -> after |
| `engine.install` | `{"shortcut"?: bool}`: whether to create the GUI shortcut, the question the terminal asks after its confirmation | `cli.install_engine_autostart`, exactly `agimaestro engine install`: the entry, the launcher and the Engine. The preview names the platform mechanism and the entry it creates (the task name, the unit file or the plist), the exact command, the environment names the entry keeps (never their values) and the GUI shortcut when asked (and that macOS creates none). A redirected data directory is `400 invalid`. The request is served by the very Engine the install stops on Linux and macOS, so the family installs the entry whole first and hands the stop and the start to the detached helper `engine.restart` uses: the answer reaches the browser before the Engine stops, and the entry is written even though it does |
| `engine.uninstall` | `{}` | `cli.uninstall_engine_autostart`, exactly `agimaestro engine uninstall`: the entry, the launcher, closing any running tray icon, and the stop. The preview names the platform mechanism, the entry it removes, the GUI shortcut, the notification-area icon closing, and the stop. On Windows it says the environment file stays, and never shows its contents. The entry and launcher are removed whole first, the tray icon is asked to close, and the stop is written without waiting, so the answer reaches the browser before the Engine stops |
| `mcp.register` | `{"client": kind, "name"?: str}`: a kind of `mcp_auth.REGISTERABLE_KINDS` other than `generic` | `cli.register_mcp_client`, exactly `agimaestro mcp register`: the token and the client's configuration. The preview names the client program, the configuration file it writes into (a path where the program knows one) and that a bearer token is created and written there as `AGI_MAESTRO_MCP_TOKEN` — never the token. A client whose own CLI is not on this machine is `400 invalid`, and so is `generic`, whose whole point is showing the token once |
| `mcp.revoke` | `{"name": str}` | `cli.revoke_mcp_client`, exactly `agimaestro mcp revoke`: the token stops working at once. The preview names the client, its programs and the ids of the rows whose tokens stop working — never the token — and a name with no active row is `400 invalid` |

**No secret in an answer.** No preview, commit answer, job result or log of these families carries the MCP token or the
Engine's token (ADR 0019 §2.4): the previews are built with the `<token>` placeholder, the registration's answer drops
the token, and the `generic` client is refused rather than answered without it. The environment an autostart entry
keeps is named by its variable names, and the Windows environment file by its path.

**The repository's code and runtime (part 6b).** `context set`/`remove`/`check`, `runtime add`/`remove`/`exposure` and
`bench run` are human-only in the terminal — an interactive terminal plus a typed confirmation — and the GUI's
confirmation plus the GUI password replaces that gate for the GUI path only (ADR 0019 §2.1); the terminal keeps its
gate. Each family runs the function the command runs after its own confirmation, so the effect is the terminal's, and
each preview names exactly what the confirmation must name. `context check` and `bench run` start the repository's own
code, which can take minutes, so each runs as an Engine job (`context_check`, `bench_run`) and the request answers the
job's id and its log. An image item carries the download-style fields of part 6a — `download`, `source`, `size_bytes`
and `digest` — with `download: false`: the declaration refuses an image that is not present locally, so nothing is
ever pulled here.

| `family` | `payload` | runs |
|---|---|---|
| `context.set` | `{"project", "context": {"compose"?, "service"?, "image"?, "argv"?, "port"?, "ready_path"?, "start_timeout"?, "env"?}}`: exactly the fields `context set` takes, `env` as `KEY=VALUE` pairs | `cli.save_runtime_context`, exactly `agimaestro context set`: the declaration, its pins and the `RUNTIME_CONTEXT_SET` event. The preview names the project, every field before -> after — the mode, the image with its local ID (every image of a compose file's started set), the start argv, the working directory, the port, the readiness probe, the environment's **names** (each compose service's own) and the caps — and that `context check` and the UI flows run this command in the sandbox. The command's own refusals are `400 invalid`: an image that is not present locally, `image`/`argv`/`env` in compose mode, `service` without `compose`, a missing `argv` in image mode. The answer is the `context show` document with every environment value replaced by `***` |
| `context.remove` | `{"project"}` | `cli.remove_runtime_context`, exactly `agimaestro context remove`: the row and the `RUNTIME_CONTEXT_REMOVED` event. The preview names the project, the declaration removed and what stops running with it — `context check`, the UI flows and the audit's runtime step. A project with no declaration is `400 invalid` |
| `context.check` | `{"project"}` | `cli.check_runtime_context`, exactly `agimaestro context check`, as a `context_check` Engine job (`dedupe_key = "context_check:<project>"`). The preview names the sandbox image with its pinned local ID, the start argv, the network (`--internal` with gateway mode `isolated`, Docker 28.0 or newer), the resource limits, the start timeout and the job. A project with no registered repository, no declaration or a declaration that does not rebuild is `400 invalid` |
| `runtime.add` | `{"project", "source": "docker:<name>"\|"file:<path>"\|"command:<argv>"}` | `runtime_signals.add_source`, exactly `agimaestro runtime add`: the row and the `RUNTIME_SOURCE_ADDED` event. The preview names the source kind and its target; for `command:` the item that names the exact argv carries `"runs_on_host": true` and its `argv`, because that command runs on this computer at every pull. The command's own parser refuses a shell, a wrapper, an inline-code interpreter, a credential-bearing argument, a symlink and an invalid Docker name, and a source the project already has is `400 invalid` |
| `runtime.remove` | `{"project", "id"}`: the id `runtime list` prints | `runtime_signals.remove_source`, exactly `agimaestro runtime remove`: the row and the `RUNTIME_SOURCE_REMOVED` event. The preview names the source removed — its id, its kind and what it read. An id the project does not have is `400 invalid` |
| `runtime.exposure` | `{"project", "exposure": "none"\|"local"\|"all"}` | `runtime_signals.set_exposure`, exactly `agimaestro runtime exposure`: the column and the `RUNTIME_EXPOSURE_CHANGED` event. The preview names the exposure before -> after and which backends would receive scrubbed templates, before and after — none, only a candidate whose backend is verified loopback (named from the backend registry), or every candidate including a remote provider. A level the command does not know is `400 invalid` |
| `bench.run` | `{"project", "benchmarks"?: [names]}`: an empty list is every declared benchmark | `cli.measure_benchmarks`, exactly `agimaestro bench run`, as a `bench_run` Engine job (`dedupe_key = "bench_run:<project>"`). The preview names each benchmark with the argv the measurement runs (the export flag appended), the sandbox image with its local ID, the resource limits, the time it may take (the sum of the benchmarks' own timeouts) and the job. The command's own pre-flight is `400 invalid`: an unreadable `[benchmark]` section, a project with no repository or no runtime context, a declaration that does not rebuild, no declared benchmark and a name the project does not declare |

**The Routine families of part 6b.** `runtime pull`, `weekly`, `recover` and `verify-backup` are Routine (ADR 0019
§2.2): the session and a confirmation, never the password.

| `family` | `payload` | runs |
|---|---|---|
| `runtime.pull` | `{"project"}` | `runtime_signals.pull_project_sources`, exactly `agimaestro runtime pull`: the sources are read in memory and only the scrubbed signatures are upserted. The preview names the project, the sources a pull reads and that only scrubbed signatures are stored |
| `schedule.run_all` | `{}` | `cli.run_all_schedules_now`, exactly `agimaestro weekly`: the schedules are synced and every enabled one is enqueued now. The preview names every enabled schedule with its cron and its next run, and says the schedule's own next run is not moved |
| `maintenance.recover` | `{}` | `cli.run_recovery`, exactly `agimaestro recover`: the disk check, the integrity check, a verified backup, the stale runs, the interrupted deliveries and the moved repositories. The preview names every step in the order the pass runs them |
| `maintenance.verify_backup` | `{"backup"?: name}`: the newest backup in the data directory's backups folder when none is named | `cli.verify_backup_document`, exactly `agimaestro verify-backup`: the backup is copied into a temporary file, its integrity and foreign keys are checked and its tables are counted. The preview names the backup — its name, its path and its size — and that the restore goes to a temporary file. Only a regular file inside `<home>/backups` is ever named: a name that is not there, or one that is not a name, is `400 invalid`, and so is a symlink or a path that resolves outside the folder. A backup that is not a readable SQLite database is `400 invalid` naming the file, never a `500` |

**The off-machine sends and the credentials (part 6c).** `report upload`, `advisories export`, `notify webhook
set`/`remove` and `engine rotate-token` are human-only in the terminal — an interactive terminal plus a typed
confirmation — and the GUI's confirmation plus the GUI password replaces that gate for the GUI path only (ADR 0019
§2.1); the terminal keeps its gate. Each family runs the function the command runs after its own confirmation, so the
effect is the terminal's, and each preview names exactly what the confirmation must name. None of them has an Engine
job of its own, so each runs inline with the command's own timeout (`gh`'s 120 s). **No answer carries a secret**
(ADR 0019 §2.4): the webhook is named by its scheme and host only, and the rotated token is never returned.

| `family` | `payload` | runs |
|---|---|---|
| `report.upload` | `{"run_id"}` | `sarif.upload_sarif` with the plan `sarif.upload_plan` computed for the preview, exactly `agimaestro report upload`: the run's SARIF document goes to GitHub code scanning through `gh api`. The preview's items are `destination` (`code_scanning`, "GitHub code scanning"), `repository` (the repository's name, with `owner/name` as its detail), `ref`, `commit`, `visibility` (`public`, `private` or `unknown`), `sarif` (with `results`, `total_results`, `repository_scope_results`, `rules`, `files`, `paths` — the first five — and `digest`, the SHA-256 of the document that is sent) and `credential` (`gh_cli`, the `gh` CLI's login, never its token). The counts are the ones the upload sends: `upload_plan` drops the repository-scope results exactly as `upload_sarif` does, and `repository_scope_results` names how many stay local. The digest is one of the items, so the preview token covers the whole payload and a finding that changed between the confirmation and the click is `409 state_changed`; the commit sends the document the preview verified instead of building a third copy. The command's own pre-flight is `400 invalid`: an unknown run, a `gh` that is not logged in or has no `security_events` scope, a private repository without Advanced Security, a run with no commit or no ref. The answer is the command's document: what was sent, what was left out and the upload's id |
| `advisories.export` | `{"run_id", "advisories": [ids]}`: the GUI always names its selection, and an absent or empty list is every open advisory of the run — the read the checklist makes, never a commit | `advisories.export_document` with the plan the preview verified, exactly `agimaestro advisories export`: one GitHub issue per advisory, with the labels `agimaestro`, `advisory` and the advisory's severity; a label the repository does not have yet is created, and a label that cannot be created is dropped rather than losing the advisory. The preview's items are `repository`, `visibility`, one `issue` per advisory to open (its title as the label, `labels`, `severity`, `location` and `exported: false`) and one `skipped` per advisory that already has an issue (its title, `labels`, `severity`, `location` and `exported: true`). A plan with nothing to open names no repository and makes no `gh` call, exactly as the command's own early return. An unknown run, an id that is not an open advisory of the run, and a run with no open advisory are `400 invalid`. The answer is the command's document: `exported`, `skipped`, `failed` and `requested` |
| `notify.webhook_set` | `{"url", "format"?}`: the address, and one of `WEBHOOK_FORMATS` (`generic`, `ntfy`, `discord`), `generic` by default — the same choice the terminal's `--format` makes. There is no secret: the terminal's command takes none | `notifications.write_webhook`, exactly `agimaestro notify webhook set`. The preview's one item is `webhook`: its `id` is the host, its `detail` the origin and the format, and it carries `origin` (the scheme and the host only), `format`, `events` (the events `[notifications]` delivers) and `payload_fields` (the fields that format's body really carries: the generic body's `event`, `severity`, `project`, `title`, `ids`, `link`, `at`, `ntfy`'s `title`, `severity`, `project`, `ids`, `link`, or `discord`'s `title`, `project`, `event`, `link`). The address's path and its query appear in no preview, commit answer, error, alert, event or job row. An address that is not `https://`, one with userinfo and an unknown format are `400 invalid`, and the refusal never repeats the address. The answer names the host, the format and the file |
| `notify.webhook_remove` | `{}` | `notifications.remove_webhook_document`, exactly `agimaestro notify webhook remove`: the file that holds the address is deleted. The preview's one item is `webhook` — the host as its `id`, the origin as its `detail`, `origin`, `events: []`, `payload_fields: []`, `before: "set"` and `after: "removed"`. No webhook set is `400 invalid`. The answer names the host, the file and whether there was one |
| `engine.rotate_token` | `{}` | `engine.api.rotate_token`, exactly `agimaestro engine rotate-token`: a new `engine-token` in the data directory, readable by the user only. The preview's items are `token` (`api_token`, with `path` — the file the new one is written to — and `clients`, the names of what really uses the API token: the HTTP clients that send it as a bearer to `/api/v1`, and the SSE streams they open with it) and `session` (`gui_session`, unaffected: the GUI uses its own session cookie). A warning says that MCP clients keep working: each one authenticates over stdio with its own `AGI_MAESTRO_MCP_TOKEN`, not with `engine-token`. **The new token is never returned**: the answer names the file and says the token was not returned. The command still prints it once, for the user to put in a client's configuration |

A family whose payload carries a secret is never proposed as a card: `agimaestro_propose_decision` refuses
`notify.webhook_set`, because a card stores its payload and a secret is never written to `decision_proposals`.

## Never over HTTP

These stay on the terminal (ADR 0015 §5). The decisions of ADR 0018 §3 are the amendment: each of them has exactly
one GUI route under `/ui/api/decisions/...` (and its alias under `/ui/api/ops/...`), which needs a GUI session and,
where the decision is critical, the GUI password — and no `/api/v1` route at all. The Routine operations of
[ADR 0019](adr/0019-full-control-from-the-gui.md) §2.1 are the second amendment: `audit-now`, `schedule run-now`,
`jobs cancel`, `jobs resume`, `recover-verification`, `backup`, `integrity-check`, `maintenance prune`, `notify test`
and `gui --logout-all` are the families of [The operations](#the-operations), with the session alone. The Off-machine
and install operations of §2.1 are the third amendment: `tools pull`, `embeddings set`, `engine install`/`uninstall`
and `mcp register`/`revoke` are the `offmachine` families of [The operations](#the-operations), with the session and
the GUI password, and so are `context set`/`remove`/`check`, `runtime add`/`remove`/`exposure` and `bench run`; the
Routine operations of the same part — `runtime pull`, `weekly`, `recover` and `verify-backup` — are the families
`runtime.pull`, `schedule.run_all`, `maintenance.recover` and `maintenance.verify_backup`, with the session alone. The
off-machine sends and the credentials of §2.1 and §2.4 are the fourth amendment: `report upload`, `advisories export`,
`notify webhook set`/`remove` and `engine rotate-token` are the `offmachine` families `report.upload`,
`advisories.export`, `notify.webhook_set`, `notify.webhook_remove` and `engine.rotate_token`, with the session and the
GUI password, and no answer of theirs carries the webhook's address or the rotated token. `discover-projects` is a
Read of §2.6 and has its own route, `GET /ui/api/projects/discover`, with the session alone.
Everything else on this list keeps no route anywhere:

- APPLY and decision saving — **the GUI route is `POST /ui/api/decisions/preview` and `/commit` with the family
  `findings.decide`**;
- approval, and authorizing an execution — **the GUI routes are the families `execution.authorize` and
  `execution.resume`**; starting an approved execution is the family `execution.start`;
- the quota-spending model operations (`models sync`, `measure`, `probe`, `research`, `evidence`, `setup`, `propose`)
  and `replan-remediations` — **the GUI routes are the families `models.sync`, `models.measure`, `models.probe`,
  `models.research`, `models.evidence`, `models.setup`, `models.propose` and `remediations.replan`**;
- `model-dispatch` (one routed model call) — **the GUI route is the family `models.dispatch`**, as a `model_dispatch`
  Engine job, with the routing decision named in its preview and no model called there;
- routing approval and policy changes — **the GUI routes are the families `routing.proposal.approve`,
  `routing.proposal.reject`, `routing.restore`, `routing.deactivate` and `routing.auto_approve`**; a routing
  policy change keeps no route at all;
- changing a project's settings (the read is `GET /api/v1/projects/<key>/settings`) — **the GUI route is the family
  `project.settings`**; every setting of `config.toml` is the families `config.set`, `config.reset` and
  `config.set_table`, and registering or disabling a project is `project.register` and `project.remove`;
- a schedule's cron and switch — **the GUI routes are the families `schedule.set`, `schedule.enable` and
  `schedule.disable`**;
- the APPLY auto-approval policy — **the GUI routes are the families `apply_policy.set` and
  `apply_policy.remove`**;
- the advisor's backend and model — **the GUI route is the family `advisor.set`**;
- MCP registration — **the GUI routes are the families `mcp.register` and `mcp.revoke`** (the `generic` client stays
  in the terminal: its token is shown once, and the GUI never shows a secret);
- rubric and suppression approval — **the GUI routes are the families `rubrics.approve`, `rubrics.revoke`,
  `suppressions.approve` and `suppressions.revoke`**;
- `tools pull` — **the GUI route is the family `tools.pull`**, as a `tools_pull` Engine job;
- `engine install` and `engine uninstall` — **the GUI routes are the families `engine.install` and
  `engine.uninstall`**; the Engine's own control is `engine.restart` and `engine.stop` (starting the Engine is
  `engine start`, which the restart helper runs);
- token rotation — **the GUI route is the family `engine.rotate_token`**, and its answer never carries the new token;
- the webhook's address — **the GUI routes are the families `notify.webhook_set` and `notify.webhook_remove`**, which
  name the webhook by its scheme and host only, and the read `GET /api/v1/notifications/webhook` answers the origin
  and the format and nothing else;
- `report upload` (it sends the findings to GitHub code scanning) — **the GUI route is the family `report.upload`**;
- `advisories export` (it opens GitHub issues in the user's repository) — **the GUI route is the family
  `advisories.export`**;
- `runtime add` and `runtime remove` (configuring runtime log sources is human-only) — **the GUI routes are the
  families `runtime.add` and `runtime.remove`**; `runtime exposure` is the family `runtime.exposure`, and
  `runtime pull` is the Routine family `runtime.pull`;
- `embeddings set` (it answers the one question about the data's safety: whether a small local model may do the
  matching) — **the GUI route is the family `embeddings.set`**;
- `findings unmerge` (it splits a merge back into its sources) — **the GUI route is the family `findings.unmerge`**;
- `learning undo` and `learning disable`/`learning enable` (undoing a rule reopens findings and tombstones the
  pattern; the switch decides whether the program suppresses findings on its own) — **the GUI routes are the families
  `learning.undo`, `learning.disable` and `learning.enable`**.
- `context set` and `context remove` (declaring how the repository's application starts is the owner's
  consent, pinned to the compose file's hash and the image IDs) — **the GUI routes are the families `context.set` and
  `context.remove`**.
- `context check` (it starts the repository's own code in the sandbox; the typed confirmation is the consent) —
  **the GUI route is the family `context.check`**, as a `context_check` Engine job.
- `bench run` (it runs the repository's own code in the sandbox and measures it; the typed confirmation is the
  consent) — **the GUI route is the family `bench.run`**, as a `bench_run` Engine job.
- `weekly`, `recover` and `verify-backup` — **the GUI routes are the Routine families `schedule.run_all`,
  `maintenance.recover` and `maintenance.verify_backup`**, with the session alone.

A request to any of them is `404` under `/api/v1`: there is no route, not a refused one. That includes a path shaped
like an MCP tool name (`/api/v1/agimaestro_save_decisions`, `/api/v1/agimaestro_authorize_execution`, ...).

## Trust

The API is a new local attack surface, and it is treated as one: loopback only, a bearer token compared in constant
time, the `Host` and `Origin` checks, a body limit, and no action that needs a human — the GUI's decision routes are
the one exception, and they need a session cookie and, for a critical decision, the GUI password. The same-user
threat stays out of scope, as [ADR 0007](adr/0007-trust-model.md) says.

Repository text is untrusted here as in MCP. The API returns it as data — a finding's evidence, a report's prose, a
project's display name — and never interprets it. A client that shows it must treat it the same way.
