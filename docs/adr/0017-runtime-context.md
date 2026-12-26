# ADR 0017: The runtime context for UI and benchmark checks

Status: accepted (2026-12-09)

## Context

ADR 0014 put four checks in wave 3 because they need a running application: `INFRA-RUNTIME`, `INFRA-IAC`,
`UI-RUNTIME` and `PERF-BENCH`. ADR 0016 §3 turned `INFRA-RUNTIME` into an enrichment that reads the logs of an
application someone else runs. ADR 0016 §6 left `UI-RUNTIME` and `PERF-BENCH` to this ADR: both need the program
itself to start the application, reach it with a browser or an HTTP client, and measure it. Until now they stay in the
catalog and no profile runs them.

Starting an application means running the repository's code with its dependencies, for longer than a test, with a
network port. That is a new kind of action, and the repository is untrusted input (ADR 0013).

### Owner decisions, 2026-12-09

- **Where the application runs:** the program starts it itself, inside the container sandbox, never against an
  application that is already running on the machine.
- **The browser:** the official Playwright container image, pinned by version and digest, downloaded once with the
  owner's consent and kept with a holder container, like the tool images.
- **Performance budgets:** from the project's rules. Without a budget, `PERF-BENCH` reports only a measured regression
  against a base commit.
- **Profiles:** only `pre-release` runs the two checks, plus any profile the owner builds and a one-off
  `--checks +UI-RUNTIME` or `+PERF-BENCH`.

### Rules that apply to every section

The rules of ADR 0016 apply:

- Human-only commands need a terminal and a typed confirmation, are refused under `AGI_MAESTRO_ROLE=advisor`, and are
  never offered over MCP or the HTTP API. ADR 0015 §5's never-over-HTTP list grows with every one named here.
- The CLI, the MCP read tools and the API read endpoints build the same document from one function, with `--json` and
  the exit codes of ADR 0013 §5.
- Every table that keeps data gets a retention category.

## Decision

### 1. The runtime context

#### The declaration

The human-only command `agimaestro context set --project <key>` declares how to start the application, in one of two
forms.

**`--image IMAGE --argv ... --port N`:** an argv run in a local image. The default image is the project's
`project_settings.test_image` (ADR 0012 §5).

**`--compose FILE --service NAME [--port N]`:** a compose file in the repository and the service to start. `--port`
may be left out only when the service declares exactly one port in `ports` or `expose`.

**Readiness:**

- an HTTP path, probed with `GET`;
- one probe every 2 s, each with a 5 s timeout;
- redirects are not followed, and only a 2xx answer counts as ready;
- the start timeout defaults to 120 s, at most 600 s.

**Environment:** explicit non-secret `KEY=VALUE` pairs.

**Credentials are refused, never rewritten.** ADR 0016 §3's credential rules apply to every one of these:

- the environment names and values;
- the start argv;
- in a compose file, each service's `environment`, `command`, `entrypoint` and `healthcheck`.

A name like `*_PASSWORD`, `*_SECRET`, `*_TOKEN` or `*_KEY`, or a value or argument that looks like a credential, refuses
the declaration with the reason. Values that pass are stored unchanged.

**The consent:**

- The command shows exactly what will run: every image with its local image ID, the argv or the services, the port,
  the environment and the caps.
- It states that the repository's code will run in the sandbox.
- The typed confirmation is the consent.

**The pin:** the declaration stores the SHA-256 of the compose file and the local image ID (`sha256:...`) of every
image.

- Containers are started by those image IDs, never by a mutable tag.
- A changed compose file, or an image whose ID no longer matches, makes the context stale. The checks do not start, and
  the report says `context approval stale; run agimaestro context set --project <key>`.

**Read and remove:**

- `agimaestro context show [--project <key>]`, the MCP read tool `agimaestro_runtime_context` and `GET
  /api/v1/context[?project=<key>]` are read-only and built from the same function.
- `agimaestro context remove --project <key>` is human-only.
- `context set` and `context remove` join ADR 0015 §5's never-over-HTTP list.

#### The compose file is an allowlist

The program parses the compose file itself and never hands it to `docker compose`.

**Input limits:**

- the file is at most 64 KB, and YAML anchors are bounded;
- there is no `${VAR}` interpolation from the host, no implicit `.env` and no override files;
- every file the compose file names must stay inside the worktree, and a link is refused.

**Top-level keys:** only `services` and `volumes`.

- A top-level volume entry must be an empty mapping: `driver`, `driver_opts`, `external` and `name` are refused.
- Every named volume is created fresh for the run, with a run-scoped name and the context labels.

**Service keys:** only these.

- `image`, `command`, `entrypoint`, `working_dir`.
- `environment`: explicit `KEY=VALUE` only. A valueless entry, which would pass a host variable through, is refused.
- `depends_on`: acyclic, and at most 5 services in all with the declared one.
- `healthcheck` and `expose`.
- `ports`: read for the port number only, never published.
- `volumes`: declared named volumes only. Bind mounts are refused.

**Any other key refuses the declaration, naming the key.** That includes `build`, `user`, `privileged`, `cap_add`,
`devices`, `security_opt`, `network_mode`, `pid`, `ipc`, `uts`, `cgroup`, `cgroup_parent`, `userns_mode`, `sysctls`,
`volumes_from`, `include`, `extends`, `env_file`, `secrets` and `configs`.

**No image is pulled or built during a run.** A missing image makes the checks unavailable with the reason. Building or
pulling images stays the owner's own step, outside the audit.

#### Where it runs

**The network:**

- The program starts every container itself with `docker run`.
- One Docker network is created with `--internal` for each context. The application, its dependencies, the readiness
  probe, the browser and the benchmark runner are all attached to it.
- Each container gets a unique name, `agimaestro-ctx-<context_id>-<service>`, and a network alias for its service name.
  The others reach it as `http://<service>:<port>`.
- No port is ever published to the host. The host (through the bridge gateway or `host.docker.internal`), the Engine
  API and the internet are unreachable from inside.

**Every container:**

- `--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, a non-root `--user`, and `--read-only`;
- size-capped `tmpfs` at `/tmp` and `/run`, with `HOME=/tmp`;
- `--pids-limit 512`;
- `--log-opt max-size=10m --log-opt max-file=2`;
- CPU and memory caps divided so that their sum never exceeds the context's cap. The context cap defaults to 4 CPUs and
  4 GB, and no container gets more than 2 CPUs and 2 GB.

**The browser container:**

- It runs under Docker's default seccomp profile: never `--privileged` and never an unconfined profile.
- It launches Chromium with `--no-sandbox`, because the container is its sandbox.
- It has a bounded `/dev/shm`.

**The code:**

- The repository is mounted read-only at `/work`, or at the service's `working_dir`.
- It is an export of the audited snapshot, never the live working tree. It is sanitized as ADR 0012 does: links,
  untracked secret files and database files are removed.
- No host path is mounted writable, and the Docker socket is never mounted.

**No secret is ever injected.** An application that cannot start without real credentials does not start, and the
checks report that as the reason.

**When the context cannot run** (Docker is unreachable, an image is missing, the declaration is stale, the app crashes
or never becomes ready), the two checks are skipped and the reason goes in the report's scope. The audit goes on; the
program never falls back to running the app on the host.

#### Labels, teardown and orphans

**Labels:** every container, network and volume of a context carries:

- `agimaestro.context=<context_id>`, unique for each start;
- `agimaestro.run_id=<run_id>`;
- its owner: `agimaestro.job_id=<job_id>` for an Engine job, or `agimaestro.pid` and `agimaestro.process_start` for a
  foreground command.

**Teardown:**

- It runs after the database transaction commits. It is bounded in time and idempotent.
- It runs after the checks, after a failure or a timeout, and after a cancelled job: after the cancel hook's transaction,
  never inside it.

**Orphans:**

- The Engine's start-up and periodic recovery, and retention, remove a context only when its owner is gone: its Engine
  job is not `RUNNING`, or its foreground process is no longer alive. The process is checked by pid and start time, as
  ADR 0015 §1 does.
- Nothing touches a holder container (`agimaestro.keep=true`, `agimaestro-keep-*`).

#### The application's own logs

The application's logs during the checks go through ADR 0016 §3's in-memory pipeline, which scrubs them, mines
templates and maps frames.

- They are stored in their own table, `sandbox_log_signatures`, keyed by run and signature.
- They never enter `runtime_signatures`.
- Production reads never see them: `runtime_seen`, the audit's focus, the after-deploy watches and the templates of the
  model exposure.
- They are evidence for that run's findings only, and can give its findings file pointers through their mapped frames.

### 2. `UI-RUNTIME`

#### The browser

**The image:**

- The official Playwright image (`mcr.microsoft.com/playwright`), pinned in `tools.json` by version and by the digest of
  its multi-architecture manifest list.
- The implementation records the version, the digest and the official page it read them from.

**`tools.json` gains these fields:**

| Field | Meaning |
|---|---|
| `optional` | A plain `agimaestro tools pull` skips the entry. |
| `container_only` | The tool never falls back to `PATH`. |
| `approx_size_mb` | Shown at consent. |
| `source_url` | Where the pin was read from. |
| `assets` | Each with a name, a version, a URL and a SHA-256. |

**The download:**

- `agimaestro tools pull --tool playwright` downloads the image after a typed consent that states its size.
- It then creates the holder container.
- `maintenance.tools_check` reports the image as missing only when an enabled project declares a runtime context.

**axe-core:**

- It is a pinned asset: a standalone release file, downloaded with the same consent.
- It is checked against its SHA-256 at download and on every run, and mounted read-only into the browser container.
- It is kept in the program's cache directory, exempt from retention.

A missing or mismatched image or axe-core file makes `UI-RUNTIME` unavailable, and the report says why.

#### What it runs

The program's own runner, inside the browser container, runs two kinds of navigation.

**A crawl:**

- It follows same-origin links from the start page, at most depth 2 and 30 pages.
- URLs are normalized: the fragment is dropped, and only the first 5 distinct query variants of a path are kept.
- Each page waits for the load event, then for 2 s of network quiet, capped at 15 s per page.

**Declared flows** (`[[ui_flows]]`):

- Each flow has a name, a start path, at most 20 steps and a 60 s timeout.
- The steps are `goto` (a relative, same-origin path), `click` (a CSS selector), `fill` (a selector and a value),
  `press` (a selector and a key) and `expect_status` (a status code for the last navigation).
- Absolute URLs and other schemes are refused.
- A `fill` value is checked like an environment value: a credential is refused.

The project's own end-to-end suites are not run in this ADR's first implementation.

#### What it reports

| What | Where | Severity |
|---|---|---|
| A 5xx response from the application's origin | crawl and flows | HIGH |
| An uncaught page error | crawl and flows | HIGH |
| An accessibility violation of critical impact | crawl and flows | HIGH |
| A console error | crawl and flows | MEDIUM |
| An accessibility violation of serious impact | crawl and flows | MEDIUM |
| A status other than the flow's `expect_status` | declared flows only | MEDIUM |

The crawl never reports a 4xx.

#### Evidence: E1

These are deterministic results of a program, like a tool's hits, so `UI-RUNTIME` produces E1 findings. This ADR
amends ADR 0014 §3 and the catalog accordingly.

**One finding per signature and selector:**

- The tool evidence holds the check, the signature, the selector, the rule or status, and the sorted list of the pages
  or flows where it appeared.
- The signature is an axe rule id, a scrubbed console template, or a status code with its normalized route.
- The fingerprint is `(check_id, signature, selector)`. The same error on many pages is one finding.

**The recheck:**

- After a fix, a dedicated runtime recheck handler (never `tool_runner.run_tool`) runs every listed page or flow again in
  a fresh context.
- Acceptance follows ADR 0014 §3's E1 rule: the hit is gone, with no new hit of the same rule.
- The project tests (ADR 0012) and the usual diff review still apply.

**Triage:** model triage follows ADR 0014 §3, under the project's runtime exposure.

**Approval and repair scope:**

- A `UI-RUNTIME` finding without a verified file location is never auto-approved, whatever the policy; its fix needs the
  owner's APPLY.
- File pointers may come from the sandbox log frames.
- The repair limits stay in force: `[repair] max_changed_files`, `max_diff_lines`, and the secret, database, link and
  test-configuration rules.

**SARIF:** a finding without a file exports with `properties.scope = "repository"`.

**A model never invents a UI finding here.** A model-suggested UI observation is ordinary E4 from the agent passes.

#### What leaves the program

Raw page text and console text are never written to disk. Only their scrubbed signatures are stored.

The finding's own text holds only the check, the page paths, the selector, the rule or status, and the file pointers.

The scrubbed console text, URLs and page text are added through each candidate's `prompt_for`, under the project's
runtime exposure (ADR 0016 §3), and always wrapped as untrusted data:

| Exposure | Who sees them |
|---|---|
| `none` (default) | No model |
| `local` | Only a loopback-verified local model |
| `all` | Every candidate |

**Screenshots** are not stored by default.

- With `[ui] keep_screenshots = true`, one is kept per finding under `reports/<run_id>/screenshots/`.
- They are never sent to a model and never exported.
- `[retention] screenshot_days` (default 30) prunes them even when their report is kept. A pruned report takes its
  screenshots with it.

### 3. `PERF-BENCH`

#### Where benchmarks are declared

**The owner's `config.toml`:** with a required `project` key.

**The repository's `.agimaestro.toml`:** this ADR extends its schema (ADR 0014 §6) with `[[benchmarks]]` and
`[[ui_flows]]`.

- At most 20 of each, validated with the existing rules for control characters and unknown keys.
- They take effect only after `agimaestro rubrics approve`. The approval prints every benchmark argv and every flow
  step, and states that the sandbox will execute them.
- The existing hash pin makes every later edit need a new approval.
- The repository's `enable_checks` stays limited to agent checks.

An owner entry overrides a repository entry of the same `name`.

#### A benchmark's fields

| Field | Meaning |
|---|---|
| `name`, `argv` | The argv follows ADR 0016 §3's command rules: no shell, no wrapper, no inline code, no credential. |
| `parser` | `pytest-benchmark` or `hyperfine` (each read by a fixed extraction path), or `line` (a `<metric> <value> <unit>` line). |
| `metric`, `unit` | What is measured. |
| `direction` | `lower` (default) or `higher` is better. |
| budget (optional) | `stat` (`median`, the default; `p95` or `p99` only from at least 20 raw per-iteration samples), a number `budget`, and the unit. |
| `timeout` | Default 300 s. |
| `needs_app` | Whether the application must be running. |

**Where a benchmark runs:**

- It runs in the context's pinned image, with the exported snapshot mounted read-only at `/work`. The code is read from
  the mount, never baked into the image.
- A declared runtime context is required even when `needs_app` is false, because it supplies the pinned image and the
  consent.
- With `needs_app` false, the container runs with `--network none`.
- With `needs_app` true, it is attached to the context's internal network. The base always runs under the approved
  declaration, with the base snapshot mounted; a compose file from the base commit is never run.

#### The base

| Situation | Base |
|---|---|
| A feature branch | The merge-base with the default branch |
| The default branch, or a detached HEAD | The commit of the project's last completed audit |
| A recorded base that is missing from git | No base |

With no base, only budgets are checked, and the report's scope says `regression: no base commit`. With neither a base
nor a budget, the benchmark is `unmeasured: no base commit and no budget`.

#### Measurement

**Exclusive:** measurement holds the Engine's measurement lock.

- **The lock** is one leased row in SQLite (`engine_measurement_lock`), taken in `BEGIN IMMEDIATE` and released on exit,
  on cancel, or by lease recovery.
- While the lock is held, the Engine claims no new job. The holder waits up to `[benchmark] lock_wait_seconds` (default
  600 s) for running jobs to finish. When that time runs out, it releases the lock and parks `WAITING`.
- A second job that needs the lock parks `WAITING` instead of holding a slot, so two jobs never deadlock.
- A foreground command takes the same lock when it can. Otherwise its evidence says the host was not exclusive.

**Runs:**

- Base and head each run in their own container, from the same image, with the same caps. Each container makes 2 warm-up
  runs, which are discarded.
- There are 7 pairs. The order inside each pair is random, from a seed the evidence records.

**The rules, applied in this order:**

1. Any non-positive sample or median: `unmeasured: non-positive value`.
2. A noisy host: when `1.4826 × MAD / median` of either side exceeds 0.25, the result is `unmeasured: host noisy`.
3. A regression: the median of the paired ratios (head over base, inverted for `higher`) exceeds
   `1 + max(0.10, 3 × 1.4826 × MAD of the ratios)`, and the absolute difference of the medians exceeds the metric's
   floor (1 ms for times, 0 otherwise).
4. A budget violation: the head statistic is over the budget for `lower`, or under it for `higher`.

A benchmark that fails, times out or does not parse is `unmeasured` with the reason. An `unmeasured` benchmark is never
reported as slow. The gate calibrates these numbers.

**Severity:** a budget violation, or a regression whose paired median ratio is at least 1.25, is HIGH. A smaller
regression is MEDIUM. Model triage follows ADR 0014 §3, but never lowers a budget violation below HIGH.

#### Evidence: E1

A measurement is a deterministic program result, so `PERF-BENCH` produces E1 findings. This ADR amends ADR 0014 §3
accordingly.

- The evidence is kept in `benchmark_measurements`: the name, the metric, the argv hash, the base commit, the seed, the
  samples, the medians, the MAD, the budget and the status.
- The fingerprint is `(check_id, benchmark name, metric)`.
- In SARIF, a finding without a file exports with `properties.scope = "repository"`.

**A fix is accepted** when a new measurement against the same base succeeds (it is not `unmeasured`) and all of these
hold:

- with a base, the regression condition is false and the paired median ratio is at most 1.05 (inverted for `higher`);
- with a budget, the head meets it;
- the project tests pass and the diff review approves.

The recheck uses a dedicated benchmark recheck handler.

**`PERF-BENCH` findings are never auto-approved,** whatever the policy. A fix needs the owner's APPLY.

### 4. Profiles and checks

- Only `pre-release` lists `UI-RUNTIME` and `PERF-BENCH`. `quick-pr`, `standard` and `security-deep` do not.
- `parse_checks_spec` and `apply_checks_spec` accept `+ID` for a check with a `program` source and add it to the run's
  program checks. A check that also has an `agent` source is added to a pass as well. An enrichment is still refused.
- Both checks have `diff_scope = false`. Added to a diff-scope profile, their findings are not filtered by the changed
  lines.
- Every profile includes E1, so the evidence classes do not conflict.
- A project with no declared runtime context skips both checks, and the report's scope says why.

### 5. What is not decided here

- `INFRA-IAC`: it needs no running application and gets its own decision.
- Running against an application already running on the machine: declined by the owner on 2026-12-09.
- Running the project's own end-to-end suites.
- Load testing, or any traffic beyond the crawl, the declared flows and the declared benchmarks.

### 6. The gate

#### Sandbox security: a negative suite

**Compose keys:** each of these is refused, and the error names the key.

- `build`, `user`, `privileged`, `cap_add`, `network_mode: host` and `pid: host`;
- a bind mount and the Docker socket;
- `include`, `extends`, `env_file`, `secrets` and `configs`;
- a volume with `name`, `driver`, `driver_opts` or `external`;
- a valueless environment entry;
- `${VAR}` interpolation;
- more than 5 services;
- a path outside the worktree.

**Images:**

- An implicit `.env` is ignored.
- A missing image is not pulled.
- A retagged image whose ID changed makes the context stale. So does an edited compose file.

**Containment:**

- `ports` are never published.
- A write to the mounted repository fails.
- From inside the context, these are all unreachable: the Engine API port, through both the bridge gateway and
  `host.docker.internal`, and an internet address.
- The memory, CPU and process caps stop a planted runaway, and the context's total stays within its cap.

#### A fixture web application, started in the sandbox

- A planted console error, a planted 500, an uncaught page error and an accessibility violation are found.
- They are deduplicated across pages.
- The crawl stays within its bounds.
- A fix makes the recheck pass.
- A `goto` with an absolute URL is refused.

#### Data

- Under exposure `none`, a canary in the page text and in the application's logs reaches no model prompt.
- The canary is found in no file, except an opt-in screenshot.
- Sandbox signatures never change a production `runtime_seen`.

#### Benchmarks

- A planted slow path is flagged against the base.
- Ten identical runs flag nothing.
- An artificially noisy host gives `unmeasured: host noisy`.
- A budget violation is flagged.
- A `higher`-is-better metric is judged the right way round.
- A failing benchmark and a non-positive value are unmeasured.
- A no-op fix of a budget violation is not accepted.
- Two jobs that both need the measurement lock do not deadlock.

#### Lifecycle

- Teardown leaves no labelled resource after a success, a failure or a cancelled job.
- After a simulated crash, the leftovers are reaped on the Engine's next start.
- A live context of a running job, or of a live foreground process, is never reaped.
- Retention never removes a holder container.

#### Rules

- The checks run only in the profiles above.
- A repository's benchmarks and flows need the owner's approval, and an edit needs a new approval.
- The human-only commands refuse without a terminal and under the advisor role.
- Nothing is downloaded before the consent.
- A credential-looking name, value, argv token, compose field or `fill` value is refused.

#### A live run

The live run uses a disposable fixture application. Its image downloads are asked for first, and none of the owner's
own applications is started.

### 7. Order of the pull requests

1. This ADR, with the amendments to ADR 0014 §3 and §6 and to the catalog noted in their text.
2. The runtime context:
   - the declaration and its pins;
   - the compose allowlist;
   - the hardened, sandboxed start, readiness, teardown and reaping;
   - the sandbox logs.
3. `PERF-BENCH`, with the measurement lock.
4. `UI-RUNTIME`:
   - the browser image, the axe-core asset and their consent;
   - the crawl, the flows and the checks;
   - the recheck.
5. The gate.

## Consequences

- **Repository code runs as a service,** but only in a hardened sandbox: no internet, no host reachability, no writable
  host path, no Docker socket, no image pulls and no builds. The owner's typed confirmation for each project, pinned to
  the compose file's hash and the image IDs, is the consent.
- **Amendments:**
  - ADR 0014 §3: program-produced UI results and benchmark measurements are E1, with a dedicated recheck by measuring
    again. File-less ones are never auto-approved, and `PERF-BENCH` never is.
  - ADR 0014 §6: the repository rules may declare benchmarks and UI flows, which the sandbox executes after the owner's
    approval.
  - The catalog: `UI-RUNTIME` and `PERF-BENCH` list E1.
- **Downloads:** the Playwright image is large, about 1.5 to 2 GB, and optional. It is downloaded once, with consent,
  pinned and kept by a holder container, together with a pinned axe-core file.
- **Cost:** a `pre-release` audit takes longer, and benchmark measurement holds the Engine exclusively while it runs.
  The other profiles do not change.
- **The migrations:**

  | Table | Holds | Retention |
  |---|---|---|
  | `runtime_contexts` | For each project: the mode, the specification, the compose path and its SHA-256, the pinned image IDs, the readiness settings, the environment, the caps, and who approved it and when | Kept while the project exists |
  | `sandbox_log_signatures` | Run, signature, template, level, count, mapped location | `runtime_signature_days` |
  | `benchmark_measurements` | Run, finding, name, metric, argv hash, base commit, seed, samples, medians, MAD, budget, status | `record_days` |
  | `engine_measurement_lock` | The measurement lock's lease | Its lease only |

- **Retention** also gains `screenshot_days` and a sweep of labelled orphans.
