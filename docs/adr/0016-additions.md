# ADR 0016: Phase 7, the additions

Status: accepted (2026-12-09); §4 "No remote embedding provider" amended by
[ADR 0021](0021-optional-remote-embedding-providers.md)

## Context

Phase 7 of the roadmap is "Additions". The roadmap lists:

- runtime signals from the application's logs;
- the runtime context for UI and benchmark checks;
- a quota and cost dashboard;
- embedding-based matching;
- SARIF export;
- learning from decisions.

Each addition has its own gate.

### Work earlier ADRs left to this phase

- **ADR 0014 §8:**
  - Runtime signals (`INFRA-RUNTIME`), the dashboard, SARIF, embedding-based matching and learning from decisions
    stayed in the additions phase.
  - The catalog lists `INFRA-RUNTIME` (a `program` check), and `PERF-BENCH` and `UI-RUNTIME`, which need a running
    application. No profile can run them yet. (`UI-STATES` is a wave 1 agent check and already runs.)
- **ADR 0015 §8:** budget reservation for scarce models moved to the quota dashboard.
- **`docs/runtime-signals.md`:** the plan for runtime signals, approved by the owner on 2026-11-27. An ADR settles the
  details; this is that ADR.
- **The phase 5 gate:** an agent finding and a tool hit on the same defect stay two findings (cross-source dedup).
- **The phase 6 gate:** six follow-ups (§0).

### Owner decisions, 2026-12-08

1. **The order:**
   - the phase 6 follow-ups come first;
   - then SARIF, the quota and cost dashboard, runtime signals, embedding-based matching and learning from
     decisions, in that order;
   - the runtime context for UI and benchmark checks gets its own ADR (0017) and comes last.
2. **Runtime signals are deterministic by default.** No model sees a log signature: the program uses signatures to
   rank findings and to choose which files an audit reads first. A project can opt in to more (§3).
3. **Embeddings: the program asks once.** "For your data's safety, shall a small local model do this?" The program
   then picks and sets up the most suitable option itself, and the user never chooses a model.
4. **No remote embedding provider.** If the user declines the local model, matching uses deterministic similarity.
   ADR 0007 §6 stays as it is: the program holds no provider key.
5. **The program may install the local runtime itself, with consent.** When the user accepts the local model and no
   local runtime is present, the program installs one after a consent that states its source and size. This is a
   narrow exception to ADR 0014 §4 ("the program never installs a tool"), only for the embedding runtime and its
   model (§4).
6. **Learning from decisions changes ranking and suppression on its own.** Every automatic suppression is shown and
   can be undone (§5).

### Rules that apply to every section

**Human-only commands:**

- A terminal (TTY), a typed confirmation, and refused under `AGI_MAESTRO_ROLE=advisor` (ADR 0013).
- Never exposed over MCP or the HTTP API (ADR 0015 §5's list grows with them).
- They are named in each section.

**Read surfaces:** what the CLI shows, the MCP read tools and the API's read endpoints build from the same function.

**Retention:** every new table that keeps data gets a retention category in `maintenance.py`. A history window is
bounded by `[retention] record_days`.

## Decision

### 0. The phase 6 follow-ups

These ship first, as one or two small pull requests:

- **The slow first `/status`.** After an Engine start, the first `/status` takes about 50 s, and later calls take
  3-5 s. The fix profiles the cold path under `pythonw` and caches or defers the slow part.
- **`-DISC` submissions.** A follow-up verification (`-DISC`) whose verifier adds "discovered" findings is rejected as
  a whole. The fix keeps the verdicts, drops the extra findings and records an event.
- **The holder containers move into `agimaestro tools pull`.**
  - The command creates and updates `agimaestro-keep-<tool>` (label `agimaestro.keep=true`, never started) for each
    pinned image, so a host that prunes unused images keeps them. `tools status` shows them.
  - This replaces the gate's manual script.
- **Recovery.** The Engine's periodic recovery runs `recover_stale_runs`, as ADR 0015 §2 says.
- **The exit code.** `engine stop` makes the Engine exit 0. The likely cause: a console write to `sys.stdout`, which
  is `None` under `pythonw`. Task Scheduler then reports success.
- **`RepairWorker` give-up.** It rolls back to the checkpoint from before its repro itself, not only through the
  executor.

### 1. SARIF export

**The command:**

- `agimaestro report export --run <run_id> --format sarif [--include-advisories] [--out FILE]` writes SARIF 2.1.0.
- The MCP read tool `agimaestro_export_report` and `GET /api/v1/reports/<run_id>/sarif` return the same document.
- All three are read-only.

**The document holds one SARIF `run` per audit run:**

- **The rules:** `tool.driver.rules` are the catalog's checks that have findings: id, name, help text, and a default
  level from the severity.
- **The results** are the defects (E1-E3). The advisories (E4) are included only with `--include-advisories`, as
  `level: note` with `kind: informational`.
- **The location:**
  - A result has a `physicalLocation` (file and line range) when the finding has one.
  - A repository-level finding has no location. It carries `properties.scope = "repository"`, so a tool or an upload
    can treat it apart.
- **The fingerprint:** `partialFingerprints["agimaestro/v1"]` is the finding's fingerprint, so code scanning tracks it
  across runs.
- **The properties:** `check_id`, `evidence_class`, `confidence`, the verification status and, for E3, the repro's path
  and hash.
- **Suppressions:** a dismissed or suppressed finding carries a SARIF `suppressions` entry with its reason. It is not
  left out.
- **Redaction:**
  - every message and property goes through the report's redaction (`redact_report_text`);
  - a `SEC-SECRETS` finding never carries its evidence quote, only its location and rule.

**Upload is never automatic.**

- `agimaestro report upload --run <id>` is human-only. It sends the document to GitHub code scanning through `gh`.
- It checks first, and says why it cannot upload:
  - GitHub accepts uploads for public repositories, and for private ones with GitHub Advanced Security;
  - the `gh` login must have the `security_events` scope;
  - repository-level results are left out, because code scanning needs a location.

**The gate:**

- **Schema:** the documents of the gate runs validate against the bundled SARIF 2.1.0 schema. The tests use
  `jsonschema` as a dev dependency only, and the program itself keeps no dependency.
- **Counts:** every finding appears once.
- **Fingerprints:**
  - they are stable across two runs for the E1 tool hits;
  - they are stable for a replay of identical findings (the drift of LLM-worded E2 findings is §4's work).
- **Suppressions and redaction:**
  - a dismissed finding carries its suppression;
  - a planted secret never appears in the document.
- **Upload preflight:**
  - a private repository without Advanced Security is refused with the reason;
  - the command is refused without a terminal and under the advisor role.

  A live upload is optional and needs a public test repository.

### 2. The quota and cost dashboard

**What exists, and what this section adds:**

- `model_dispatches` records the requests, tokens, cost, pool, model, kind, budget scope and audit run.
  - A migration adds `project_key` and fills it in on every dispatch.
  - Old rows are backfilled from their budget scope (an Engine job names its project) where possible; the rest stay
    unattributed.
- `advisor_turns` counts as the advisor's usage. It has no project.
- The quota readers:
  - agy's windows: its parser keeps the reset time it drops today;
  - Codex: its reader already reports two windows (primary and secondary), each with a reset time;
  - Mistral spend: a reader is added if Vibe can report it, otherwise it stays unknown;
  - the others stay unknown, and the dashboard says so.
- A new table, `quota_samples`, records every quota read by `(pool, window)` with its reset time, so a window's use
  can be followed between resets. A pool with two windows is never mixed into one. It is pruned by retention.
- The samples are kept fresh: the Engine re-reads the quota of every installed backend at its start and then at most
  every 30 minutes (`quota_refresh.QUOTA_REFRESH_SECONDS`), in a background thread with a guard, and the Usage
  screen's refresh button asks for the same re-read on demand (`POST /ui/api/usage/quota-refresh`). Reading is free,
  so a stale sample is never the only thing the dashboard has. Every window says how old its reading is (`read_at`,
  `stale`), and a window whose reset time has passed reports no percentage — the old one belongs to the window that
  ended — with the reason "the window has already reset".

**The surfaces:**

- `agimaestro usage` (with `--json`), by period (today, 7 days, 30 days, a month), grouped by project, kind, pool or
  model;
- `GET /api/v1/usage`;
- the MCP read tool `agimaestro_usage`.

All three build the same document. A period longer than `[retention] record_days` is cut, and the document says so.

**The forecast:**

- For each quota window, the time it runs out at the rate measured from `quota_samples` since its last reset.
- With fewer than two samples since the reset, or with no reset time, the forecast is "unknown". It never guesses.
- Each reason carries a stable `reason_code` (`no_reader`, `no_sample`, `no_reset`, `too_few_samples`,
  `no_consumption`, `no_percentage`, `unreadable_time`, `already_reset`), so the GUI localizes it and the English
  text stays for the CLI, the API and the advisor.

**Reservation for scarce models:**

- **The setting:** `[quota.reserve]` in `config.toml`, for example
  `"Gemini Models" = { percent = 20, for = ["verification", "repair"] }`. `percent` must be from 1 to 90; anything
  else refuses to load, with the reason.
- **Where it applies:** the dispatcher enforces it, where quota skips already live, together with
  `budget.reserve_measurement`, which every measurement path calls.
- **The kinds:** the budget kinds of ADR 0015 §8 are the keys. The dispatch already knows its budget kind (the
  dispatch bridge sets it), and it is passed into the dispatch task. There is no translation from task types, so
  `CRITICAL_VERIFICATION`, `REPAIR_PLANNING` and every later task type count under the kind their caller names.
- **The skip:** when the remaining window is at or below the reserve, a candidate of that pool is skipped for any
  other kind, with the reason `QUOTA_RESERVED`. The quota is read again first if its last sample is older than
  5 minutes.
- **No starvation:** `QUOTA_RESERVED` is a quota park, like `QUOTA_LOW`, for every kind that can meet it.
  - When it was the only candidate left, the job waits instead of failing. Its `not_before` is the window's reset time
    when the reader knows it, otherwise 15 minutes, and every wake reads the quota again.
  - A reserve park does not count toward `max_quota_parks`, so a job is never moved to `NEEDS_ATTENTION` before the
    window resets.
  - The repair worker and the `execution` kind gain this park. A sole-candidate skip there makes the job wait: it is
    not a failed dispatch, and the finding is not rolled back.
  - A measurement skipped by a reserve is postponed, not failed.
- **Unknown quota:** when the reader cannot read the window, the reserve is not enforced, and the dashboard says so.

**The gate:**

- the totals reconcile with `model_dispatches` and `advisor_turns` for a fixed set of rows, without the refused,
  skipped and pending ones;
- the forecast is right for synthetic samples, and "unknown" with one sample;
- a reserve skips a low-priority dispatch and lets a reserved kind through;
- a sole-candidate skip parks the job, and it resumes after a reset;
- an unreadable quota leaves the reserve off, and says so;
- the CLI, the API and MCP return the same document.

**Note, 2026-12-21: the agent CLIs update themselves, so their versions are checked.** agy went from 1.5.30 to 1.6.1
between 2026-12-14 and 2026-12-21 and changed its conversation records; every agy model then failed identity
attestation, and nobody was told until the owner's manual test. The discovery snapshot already recorded each
backend's version, but discovery runs only on the weekly `model_sync`, on `agents --refresh` and on `setup`, and
nothing compared versions. This section gains, without changing what it decided:

- **A cheap, frequent check.** The Engine reads the version of every installed backend at its start and then at most
  every six hours (`cli_versions.VERSION_CHECK_SECONDS`), in a background thread with a guard, exactly as the quota
  re-read above: the loop never waits for a CLI, two checks never overlap, and each backend has its own deadline. The
  reading is the one discovery uses (`Backend.read_version`: `--version`), never a login check, a model call or a
  quota read.
- **What a change does.** It stores a new discovery snapshot from the latest one's own facts
  (`discovery.refresh_versions`, so no CLI runs and no quota is spent), writes the Engine log event `CLI_UPDATED`
  (backend, old, new), records the update in `cli_updates` (migration 50) and enqueues the `model_check` job for that
  backend and version, whose dedupe key carries both, so one update gives one check.
- **The check, and what it costs.** `model_check` asks the models of that backend that the ACTIVE routing table uses
  (every tier's assignments, distinct, at most four, the first-ranked ones first) one liveness question each
  (`model_liveness.run_liveness`: `Answer with the JSON {"ok": true}`, a JSON schema, no repository context, a short
  timeout, through the normal backend dispatch so the runtime attestation still runs), under the measurement lock and
  with `max_concurrent` 1. It does not use the probe suite: a probe sends the whole fixture repository and asks for
  findings, 10-30k tokens per model, and a call that only says "this model still answers" must cost a few hundred. It
  writes no probe row, so the gate and the routing proposal read exactly what they read before, and the document's
  `tokens` says what the check spent. Every model answered: `SUCCEEDED`, and the `cli_updated` alert says "checked: N
  models still work". An identity failure, an answer that was not that JSON, or any other failure: `NEEDS_ATTENTION`
  with a reason that names the models and the new version. A pool below its reserve postpones its models, and they are
  named as skipped, never failed. `agimaestro models check [--backend B]` runs the same check on demand.
- **The model lists, in the same check.** A version is not the only thing that moves outside AGI Maestro: the owner
  removed a model from ollama and added another on 2026-12-21 and `agimaestro agents` still listed the removed one as
  ACTIVE, because the lists only refreshed on the weekly sync. The six-hourly pass also reads each installed backend's
  list (`model_watch`, through the existing `Backend.list_models()`: no model call, no quota) and compares it with the
  latest snapshot. A difference stores a fresh snapshot from the latest one's own facts
  (`discovery.refresh_models`), logs `MODELS_CHANGED` (backend, added, removed), records the change (migration 51,
  `model_list_changes`) and, when a removed model is in the ACTIVE table, makes the normal proposal
  (`model_ops.propose_document`) and activates it at once when automatic approval is on — a removed model is never
  dispatched. Added models are not measured there (that spends quota): the `models_changed` alert (severity `info`,
  English and Turkish) names them and the command that measures them, and the weekly sync measures them as before.
- **What the owner sees.** The `cli_updated` alert (severity `info`, English and Turkish) says "agy was updated:
  1.5.30 → 1.6.1; AGI Maestro is checking its models" with the time it was noticed, and the `agents` document and the
  GUI's discovery table gain "last checked" and, when the version changed in the last seven days, "updated from X".

### 3. Runtime signals (`INFRA-RUNTIME`)

This follows `docs/runtime-signals.md` and the owner's decision of 2026-12-08: deterministic by default.

`INFRA-RUNTIME` becomes an enrichment. It produces no findings of its own: it adds runtime evidence to findings and
steers the audit's focus. `checks.json` marks it so, and ADR 0014's catalog notes are updated.

**Wave 1 sources:**

- **A command,** stored as an argv list and run without a shell:
  - a shell as the program is refused unconditionally, by its normalized executable name (`sh`, `bash`, `zsh`,
    `dash`, `ksh`, `fish`, `cmd`, `powershell`, `pwsh`, `wsl`), whatever its arguments;
  - a scripting interpreter with an inline-code flag is refused (`python -c`, `node -e`, `perl -e`, `ruby -e`);
  - an argument that carries a credential is refused: a token, a password, a URL with credentials, a header, an
    `@file` reference to a credentials file;
  - it runs with a cleaned environment: only `PATH`, `HOME`/`USERPROFILE`, `SYSTEMROOT`, the locale and `DOCKER_*`;
  - it has a hard timeout of 60 s and a byte cap of 50 MB on its output.
- **A file:** a regular file only (no link, FIFO or device), read up to the byte cap.
- **Local Docker:** `docker logs --since <window> --tail <lines> <container>`.
  - The container name must match `[A-Za-z0-9][A-Za-z0-9_.-]*`.
  - Docker is reached through `ci_check.docker_runtime()`, so the WSL daemon works through `wsl.exe -e docker` and a
    Coolify host on the same machine needs no token.

Coolify's API and CLI, Sentry, `kubectl` and `journalctl` come in later waves, each with its own gate, and each
rechecks the source's facts against the version in use.

**Setup** is human-only: `agimaestro runtime add --project <key> --source docker:<name> | command:<argv> | file:<path>`
(and `runtime remove`, `runtime exposure`).

- It shows what is read, how often and where the results go, and that the application's end users have not consented
  to anything. It asks for a typed confirmation.
- The stored form of the source is scrubbed.

**The pipeline runs in memory.** A raw log line is never written anywhere: not to disk, temporary files, reports, the
event log or a transcript.

1. Fetch a window: 24 hours, at most 50,000 lines and 50 MB.
2. Parse JSON, logfmt or plain text.
3. Keep warnings and errors.
4. Scrub:
   - the secrets `redaction.py` already knows;
   - a new set of personal data rules: e-mail addresses, IP addresses, phone-like numbers, long hexadecimal or base64
     identifiers, URL query strings, and the values of fields named like `user`, `session`, `token`, `email` or
     `ip`.
5. Fingerprint the stack traces and mine line templates.
6. Map the frames to repository files and lines.

**What is kept** are signatures in `runtime_signatures`:

- the hash, the scrubbed template, the counts, the first and last seen times, and the mapped `file:line`;
- no sample line by default. `[runtime] keep_samples = true` keeps one scrubbed, truncated sample per signature;
- the rows are pruned by retention (`runtime_signature_days`, 30 by default).

**How signatures are used (deterministic):**

- **Priority.** A finding whose location matches a mapped frame gets `runtime_seen` (the count and the last seen
  time) and ranks higher. A signature only raises a rank: it never lowers one and never suppresses a finding, because
  an attacker can write log lines.
- **Focus.** The primary audit's file manifest (`generate_repo_file_manifest`) lists the mapped files first, before its
  size cap, and the audit prompt names them as the files the runtime saw failing. Verification's context packing
  (`context_pack`) puts them first too.
- **After a deploy.** For a finding with signatures whose fix was merged, later pulls record whether the signature is
  gone.
  - **Merged:** the delivery does not record a merge in every mode. So each pull first checks whether the fix's
    commit is on the default branch, by git ancestry, or by `gh pr view` for a pull request, and records `merged_at`
    once.
  - **Gone:** absent from every pull since the merge, with at least one pull taken 7 days (configurable) or more after
    it. While such a watch is active, the audit's pull runs even when the audit itself answers `NO_CHANGES`.
  - It is informational evidence. It never closes or reopens a finding on its own.

**Model exposure** is a per-project setting, human-only: `none` (the default), `local` or `all`.

- With `local`, only a local model may see scrubbed templates. `Capabilities` gains `local`, which a backend sets only
  when its endpoint is verified to be loopback (as the Ollama backend checks today).
- The templates are added per candidate through the dispatch task's `prompt_for`, never into a prompt shared by a
  mixed tier. A fallback to a remote candidate therefore never carries them.
- When models see templates at all, they see them as untrusted data, wrapped like repository content.

**When logs are pulled:** with the project's audit (an Engine job step) and on demand. Never continuously.

**The gate:**

- **Deterministic tests:**
  - a synthetic noisy log fixture: the caps hold and the time is bounded;
  - scrubbing tests for secrets and personal data;
  - a planted error maps to `file:line` and raises the matching finding, and the manifest lists its file first;
  - a log line that holds an instruction stays data;
  - with exposure `none`, no dispatch carries a template;
  - a credential-bearing or shell command is refused;
  - retention prunes old signatures.
- **A live pull** from a disposable container that the gate starts and that prints planted lines, including a
  canary string. After the pull, the canary appears nowhere in the data directory or the reports. The container's
  image download is asked for first.
- **The owner's own running containers** serve only as an optional read-only smoke test. Nothing is
  planted in them, and no other application of the owner is started for the gate.

### 4. Embedding-based matching

**Purposes:**

- cross-source dedup: an agent finding and a tool hit on the same defect become one finding with both sources (the
  phase 5 follow-up);
- matching a finding across runs when its fingerprint drifted;
- grouping similar findings for learning (§5).

**What is embedded:** a short text built from the finding's title, check and file, and a snippet of at most 20 lines.

- The snippet goes through `redact_text`.
- No snippet is read for `SEC-SECRETS`, or for a path `is_forbidden_secret_or_db_file` refuses.
- Never a whole file.

**The cache:** embeddings are cached by `(provider, model, text_hash)`. The cache stores vectors, never the text.

**The provider is chosen once, by a human-only question.** It comes in `setup`, or with `agimaestro embeddings set`:
"For your data's safety, shall a small local model do this?"

- **Yes:**
  - The program chooses the local runtime and model itself, from a pinned registry of candidates (name, tag and
    digest, size, memory need, quality), against the machine's memory and the runtimes present.
  - With Ollama present, it pulls the chosen model.
  - With no local runtime, it installs Ollama from its official source, without administrator rights where the
    platform allows:
    - on Windows, the official installer or `winget`;
    - on Linux, a versioned release archive into a user-local path, never the remote install script;
    - on macOS, the official app or Homebrew.

    Every download is a pinned version, checked against the checksum or signature its project publishes.
  - Then it pulls the model, and checks the pulled model's digest against the registry's pinned digest.
  - The question states the source and the size of everything it downloads, and the answer is the consent.
  - Under the advisor role, without a terminal, or when the install fails, nothing is installed: matching falls back
    to deterministic similarity and says why.
- **No:** deterministic similarity: shingles over the normalized text. No provider and no key.
- **Before the question is answered** (an Engine job, an MCP start): deterministic similarity, with a notice that
  `embeddings set` can change it.

The choice is stored and shown in `status`. Every report says which method matched.

**When two findings are merged:**

- **The stage:** finalization, after the tool findings were upserted.
- **The condition:** within one file only, when their line ranges overlap or are at most 5 lines apart, and either
  their check families match or the similarity is at or above a threshold. The threshold is calibrated in the gate,
  never guessed.
- **The merged finding keeps every source:**
  - the tool's `tool_evidence_json`, so the tool recheck still runs;
  - the agent's E2 source, so E3 repro-first stays possible;
  - the stronger evidence class for display.
- **The repair gates read the sources, not the class.** Today `repair.py` runs the tool recheck only for
  `evidence_class = 'E1'` and E3 repro-first only for `'E2'`, so one column cannot allow both. They change:
  - the tool recheck runs when the finding has `tool_evidence_json`;
  - repro-first is possible when the finding has an agent E2 source;
  - the display class stays the stronger one.
- **The tool's own identity:** the tool recheck and `_resolve_gone_tool_findings` read the tool's own `check_id` and
  fingerprint from `tool_evidence_json`, since a merge may join two check families.
- **A drift keeps the id and the decisions, not the lineage:** the existing finding keeps its id and the decisions
  taken on it, and takes the run that saw it again: its `run_id`, `verification_run_id`, `verified_by_run_id`, the
  verifier's conversation, the snapshot and base commit, the line range and the evidence. Its verification result
  follows the survivor (`candidate_findings.canonical_finding_id`), so `authorize-execution` can authorize the fix
  the new run verified. A drift onto a `RESOLVED` finding reopens it; a drift onto a `DISMISSED` or `SUPPRESSED` one
  reopens it when the file blob or the evidence changed (§5).
- **Aliases:** the merged-away fingerprint is kept as an alias. A later run that finds it again matches the merged
  finding. The tool recheck and `_resolve_gone_tool_findings` both read the aliases.
- **Undo:** `agimaestro findings unmerge <finding_id>` (human-only) splits a merge back into its sources, and the
  split is never merged again.

**The gate:**

- the phase 5 pairs merge: the Semgrep E1 hit and the agent's E2 command injection, and zizmor's and the agent's
  workflow permission findings;
- a labelled set of distinct findings in the same files does not merge;
- a drifted fingerprint matches;
- the cache is hit, and a model change misses it;
- unmerge splits a merge, and it stays split;
- the local path downloads only after the answer;
- the deterministic path is used when the question is declined or not yet answered;
- the install path is tested with a fake installer, never by installing in the tests.

### 5. Learning from decisions

**Inputs:**

- the human decisions (`APPLY`, `DISMISS`, `DEFER`, `SKIP`): from the terminal or confirmed by the user in a chat.
  The advisor's drafts, the auto-apply policy and `LEGACY-*` checks do not count.
  - Today `decisions.actor` is whatever the caller supplies, so it cannot tell these apart.
  - A migration adds `decisions.channel` (`terminal`, `chat`, `advisor`, `policy`). The server sets it from the
    calling context, never from the caller's arguments: a TTY for the CLI, the MCP token's client kind (the
    `advisor-session` token is `advisor`), the auto-apply policy for its own decisions. Older rows count as
    `unknown`, and learning ignores them;
- the verification verdicts;
- the repair outcomes (`finding_repair_records`);
- the runtime signals;

each by project, check, file and similar-finding group (§4).

**Ranking (automatic):**

- A finding's rank uses the project's history of its check and group: often applied ranks higher, often dismissed
  ranks lower.
- A weaker global prior applies until a project has at least 10 decisions for the check.
- The rank never moves a CRITICAL finding, or a finding with runtime signals, below its severity's band.

**Suppression (automatic, the owner's decision):**

- **The rule:** a pattern is suppressed automatically when the user dismissed matching findings at least 3 times, over
  at least 2 runs, and never applied one. A pattern is a check, an exact file path and a similar-finding group: never
  a glob over many files.
- **What the user sees:**
  - The finding is still created. Its lifecycle is `SUPPRESSED` (already allowed by the table's constraint), with a
    new `suppression_rule_id`.
  - The code paths that today handle only `DISMISSED` learn `SUPPRESSED` too:
    - `ALLOWED_LIFECYCLES`, and the MCP filter of `agimaestro_list_findings`;
    - the review's listing and the report's sections: suppressed findings go to the suppressed section, not to the
      defects;
    - the canonical promotion's reopening on a changed blob or evidence, and its `exec_eligible`;
    - the tool upsert, which keeps the lifecycle of a suppressed tool finding instead of resetting it to `OPEN`;
    - the advisory cap and closed checks.
  - It appears in the report's suppressed section, in the SARIF `suppressions`, and in `status`.
- **Reopening:** a material change of the code at the location reopens it, by the same rule that reopens a manual
  dismissal (the canonical promotion, above).
- **The commands** are `agimaestro learning rules`, `learning undo <rule>` and `learning disable`. They are separate
  from the repository-suppression command `suppressions` of ADR 0014 §4. `undo` and `disable` are human-only.
  - `undo` reopens the current matching findings at once, and tombstones the pattern, so the same dismissals never
    learn it again.
  - `[learning] auto_suppress` turns the automatic suppression off for every project; it is on by default.
- **Expiry:** a rule expires after 90 days without a new matching dismissal.

These are never suppressed automatically:

- any `SEC-SECRETS` finding, from the tool or from an agent;
- any CRITICAL finding;
- any HIGH finding of a `SEC-*` check or of `INFRA-CI-SECURITY`;
- a finding with runtime signals;
- a finding of a check that a repository or user rubric added or enabled. Findings record their rubric source for
  this.

**Routing:**

- Verified-fix success is aggregated by check family and writer model from `finding_repair_records`, with at least 5
  samples per pair.
- The result orders the repair candidates, the way `category_preference` orders the primary audit's.
- It is a measurement, not a ban: no model is excluded by name.

**The gate:**

- a deterministic replay of a synthetic decision history:
  - a pattern dismissed three times over two runs is suppressed on the next run, with its report entry;
  - `undo` reopens it at once and it is never learned again from the same dismissals;
  - a code change reopens it, and a rule expires;
  - the protected classes are never suppressed;
  - the switch turns it off;
  - the ranking orders a held-out set no worse than severity alone;
  - the routing order follows the aggregated success;
- a smoke test on the gate project's real history.

### 6. The runtime context for UI and benchmark checks

`UI-RUNTIME` and `PERF-BENCH` need a running application, a browser or an HTTP client, and a measurement environment.
ADR 0017 decides them after this ADR's additions ship. Until then they stay in the catalog, and no profile runs them.

### 7. What is not in this phase

- The GUI (phase 8).
- Continuous monitoring of logs (never).
- Automatic upload of SARIF, or automatic GitHub issues: the owner does them from a terminal (ADR 0014 §7 for issues).
- Any remote embedding provider. No key is held for one.

### 8. Order of the pull requests

1. this ADR, the roadmap, and the ADR 0014 §4 exception note;
2. the phase 6 follow-ups (§0);
3. SARIF export, then its gate;
4. the dashboard: attribution and quota samples, then the surfaces and the forecast, then the reservation, then its
   gate;
5. runtime signals wave 1: the sources and their safety, the pipeline and the table, ranking and focus, then the
   after-deploy check, then its gate;
6. embeddings: the question and the registry (with the install path), the cache, the matching, merging and aliases,
   then its gate;
7. learning: ranking, then suppression with its rules and commands, then routing, then its gate;
8. ADR 0017 (the runtime context for UI and benchmark checks).

## Consequences

- **A gate per addition.** Each addition is useful on its own and has its own gate, so the phase can stop after any
  of them.
- **What leaves the machine.** Nothing leaves it unless the user chooses: runtime signals only with a per-project
  exposure setting, and embedding text never.
- **A new kind of action.** The program may now install software: only the embedding runtime and model, only with
  consent, only from a terminal, and checked against the source's checksum or signature.
- **What automatic suppression changes.** What the user sees changes without a prompt. The guards above (the
  protected classes, the report section, reopening, undo with a tombstone, expiry, and the switch) are what make that
  acceptable.
- **The migrations:**
  - `model_dispatches.project_key`;
  - `quota_samples`, keyed by pool and window;
  - `decisions.channel`;
  - `runtime_signatures`;
  - the embedding cache;
  - the fingerprint aliases and the merge record;
  - `suppression_rule_id`, the learning rules and their tombstones;
  - the findings' rubric source.
- **Retention** gains categories for quota samples, signatures and the embedding cache.
