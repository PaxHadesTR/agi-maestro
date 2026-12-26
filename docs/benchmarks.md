# Benchmarks and UI flows

`PERF-BENCH` measures a project's declared benchmarks against a base commit and checks their budgets, and `UI-RUNTIME`
runs the project's declared UI flows in a browser. Both are decided in [ADR 0017](adr/0017-runtime-context.md) §2 and
§3. This page documents the declarations and their approval, the result parsers, the units, the statistics, the base,
the measurement lock, how one measurement runs in the sandbox, and how an audit runs the check and turns its
measurements into E1 findings.

Only `bench run` starts Docker, and only through the sandbox's one injectable runner; nothing here downloads anything
or reaches the network.

## Where benchmarks are declared

Two sources, one shape, exactly as the rubrics have ([ADR 0014](adr/0014-audit-checks-evidence-and-profiles.md) §6):

- **The owner's `config.toml`**: `[[benchmarks]]` and `[[ui_flows]]` entries, each with a required `project` key. They
  are trusted and always used.
- **The repository's `.agimaestro.toml`**: repository content, and therefore untrusted. Its entries take effect only
  while the owner's approval matches the file's SHA-256 (`projects.repo_rubric_hash`, migration 22), the same pin the
  rubrics use. An edit asks for a new approval.

An owner entry overrides a repository entry of the same `name`, and every record says which `source` it came from.

At most 20 benchmarks and 20 UI flows per source. An entry with an unknown key, a value outside its rule or a duplicate
name is reported in `refused` with the reason and never used; the rest of the document is still used. A document that
is not a table, whose `benchmarks` or `ui_flows` is not an array, or that carries more than 20 benchmarks or 20 UI
flows is reported in `error` and not used at all: the whole document is refused, not only the entries over the limit.
In the owner's configuration the limit counts each project on its own (20 benchmarks and 20 flows per project); in
the repository file it counts the whole file.

### A benchmark

| Key | Rule |
|---|---|
| `name` | `^[A-Za-z0-9_.-]{1,64}$`, unique per project in the owner's configuration and per file in the repository |
| `argv` | A non-empty array of strings, validated by `runtime_signals.sources.validate_command_argv`: no shell, no wrapper, no inline code, no credential. For `pytest-benchmark` and `hyperfine`, an argv that already holds the program's export flag (`--benchmark-json`, `--export-json`) is refused, because the measurement adds it itself |
| `parser` | `pytest-benchmark`, `hyperfine` or `line` |
| `metric` | `^[A-Za-z0-9_.:/\[\]-]{1,128}$`: the `pytest-benchmark` `name` or `fullname`, the `hyperfine` `command`, or the `line` metric name |
| `unit` | `ns`, `us`, `ms`, `s` (times) or `ops/s`, `B`, `KB`, `MB`, `count` |
| `direction` | `lower` (the default) or `higher` |
| `budget` | Optional inline table `{stat = "median"\|"p95"\|"p99", value = <positive finite number>, unit = <a unit of the same kind as `unit`>}`; `stat` defaults to `median`. `p95` and `p99` are computed from the raw per-iteration samples, so they are refused with the `line` parser, whose output is one number: use `median`, or the `pytest-benchmark` or `hyperfine` parser |
| `timeout` | Seconds, default 300, 1..1800 |
| `needs_app` | `true` or `false`, default `false` |
| `project` | The owner's configuration only, required there; refused in the repository file |

```toml
[[benchmarks]]
name = "parse-document"
argv = ["python", "-m", "pytest", "tests/test_parser.py", "--benchmark-only"]
parser = "pytest-benchmark"
metric = "tests/test_parser.py::test_parse_document"
unit = "ms"
direction = "lower"
budget = { stat = "p95", value = 2.0, unit = "ms" }
timeout = 600
needs_app = false
```

### A UI flow

| Key | Rule |
|---|---|
| `name` | `^[A-Za-z0-9_.-]{1,64}$`, unique per project in the owner's configuration and per file in the repository |
| `start` | A relative, same-origin path: it starts with `/`, has no `//`, no scheme, no whitespace or control character, at most 512 characters |
| `steps` | 1..20 tables, each holding exactly one of the five steps below |
| `timeout` | Seconds, default 60, 1..300 |
| `project` | The owner's configuration only, required there; refused in the repository file |

A step is exactly one of:

| Step | Value |
|---|---|
| `goto` | A relative, same-origin path, with the rule of `start` |
| `click` | A CSS selector, at most 256 characters without control characters |
| `fill` | `{selector, value}`: the selector as `click`, and a value of at most 512 characters (`MAX_FILL_VALUE`) checked like an environment value — a value that looks like a credential is refused, never rewritten |
| `press` | `{selector, key}`: the selector as `click`, and a key of at most 64 characters |
| `expect_status` | An integer 100..599 |

```toml
[[ui_flows]]
name = "sign-in"
start = "/login"
steps = [
    { fill = { selector = "#user", value = "owner" } },
    { press = { selector = "#user", key = "Enter" } },
    { expect_status = 200 },
]
timeout = 30
```

`UI-RUNTIME` runs these flows in the browser container, after the crawl, and a step that fails ends its flow with a
`flow_failed` hit naming the step index and kind ([runtime-context.md](runtime-context.md#ui-runtime)).

### The approval

`agimaestro rubrics approve --project <key>` approves the repository's `.agimaestro.toml`, and the same pin covers its
benchmarks and UI flows: a file whose only content is benchmarks and/or flows is approvable. A file whose `benchmarks`
or `ui_flows` section is an error is not approvable: the command refuses with the error until the owner fixes it. The
preview prints every benchmark's argv and every flow's step, every refused entry, and states:

> The sandbox will execute these benchmarks and flows inside the project's runtime context.

The repository's `enable_checks` stays limited to agent checks. `agimaestro rubrics revoke --project <key>` clears the
pin, and the repository's benchmarks and flows stop being used with it.

## The parsers

`parse_result(parser, *, metric, unit, stdout, result_file)` reads one result into a `ParsedSample`: `value` in the
declared unit, and `raw` — the per-iteration values in the declared unit, possibly empty.

| Parser | What it reads | The value | The raw samples |
|---|---|---|---|
| `pytest-benchmark` | The JSON report the program writes with `--benchmark-json` | `stats.median` of the benchmark whose `name` or `fullname` equals `metric` (exactly one, or the error names the count) | `stats.data`, when the report carries it |
| `hyperfine` | The JSON export the program writes with `--export-json` | `median` of the result whose `command` equals `metric` | `times` |
| `line` | The program's output | The last line that reads `<metric> <number> <unit>` for the declared metric and unit | none |

**Bounds.** The result file and the output are each at most 4 MB. Anything malformed raises `BenchmarkParseError` with
the reason: a document that is not JSON, a missing array, a value that is not a finite number, or a metric that matches
no entry or several. NaN and infinity are errors; zero and negative values are returned as they are, because the
statistics decide what they mean.

## The units

A metric is measured in one of `ns`, `us`, `ms`, `s`, `ops/s`, `B`, `KB`, `MB` and `count`.

- `pytest-benchmark` and `hyperfine` report seconds, so the value is converted into the declared unit, and only
  between time units: a non-time unit is refused.
- `line` already carries the declared unit.
- A budget's unit must be of the same kind as the metric's: any time unit for a time metric, and the metric's own unit
  otherwise. The program never guesses what a `KB` is next to a `B`.

## The statistics

`evaluate(*, direction, unit, budget, base_samples, head_samples, head_raw)` applies the ADR's four rules in order.
`base_samples` and `head_samples` are the paired samples (7 pairs, or no base at all); `head_raw` is the head's pooled
per-iteration samples.

1. **A non-positive value.** Any sample or median at or below zero makes the measurement
   `unmeasured: non-positive value`.
2. **A noisy host.** When `1.4826 × MAD / median` of either side exceeds `0.25`, the measurement is
   `unmeasured: host noisy`.
3. **A regression.** The paired ratios are `head_i / base_i`, inverted to `base_i / head_i` for a `higher` metric. A
   regression is a median ratio above `1 + max(0.10, 3 × 1.4826 × MAD of the ratios)` **and** an absolute difference
   of the medians above the metric's floor: 1 ms for a time, converted to the declared unit, and 0 otherwise.
4. **A budget violation.** The head statistic is above the budget for `lower`, or below it for `higher`, after the
   budget is converted to the declared unit. `p95` and `p99` are nearest-rank and need at least 20 raw per-iteration
   samples, and a budget's unit must convert to the declared one.

Rule 3 is computed before rule 4's sample-count check, so a budget that cannot be evaluated never hides a regression.
When a `p95`/`p99` budget has fewer than 20 raw samples, or its unit cannot be converted to the declared one: with a
regression, the status is `regression` and the result carries the scope note `budget not evaluated: <why>` (joined
with any other note by `; `); without a regression, or without a base, the measurement is `unmeasured: <why>` — for
example `unmeasured: p95 needs at least 20 samples`.

With no base and no budget the measurement is `unmeasured: no base commit and no budget`. With no base and a budget
only the budget is checked, and the result carries the scope note `regression: no base commit`.

The result is one document:

| Field | Meaning |
|---|---|
| `status` | `ok`, `regression`, `budget_violation`, `regression_and_budget_violation` or `unmeasured` |
| `reason` | Why it is not `ok`, or `null` |
| `base_median`, `head_median` | The medians of the two sides |
| `ratio_median`, `ratio_mad` | The median and the MAD of the paired ratios |
| `head_stat` | The head statistic the budget is compared against (the median, or the budget's `p95`/`p99`) |
| `severity` | `HIGH` for any budget violation or a regression whose `ratio_median` is at least `1.25`, `MEDIUM` for a smaller regression, `null` when it is not a finding |
| `scope_note` | `regression: no base commit` when there is no base, and `budget not evaluated: <why>` when a budget could not be evaluated but a regression was found; several notes are joined by `; ` |

`fix_accepted(before, after_measurement)` decides whether a new measurement accepts the fix of a finding: the new
measurement against the same base is not `unmeasured`; with a base, it does not regress and its paired median ratio is
at most `1.05`; with a budget, the head meets it. A no-op fix — the same measurement again — is never accepted.

`pair_order(seed, pairs=7)` is the random order inside each pair, from the seed the evidence records, so a measurement
can be replayed exactly.

## The base

| Situation | Base |
|---|---|
| A feature branch | The merge-base with the default branch |
| The default branch, or a detached HEAD | The commit of the project's last completed audit |
| A recorded base that is missing from git | No base |

`select_base(repo, *, default_branch, last_audit_commit, git=None)` returns `{"base", "head", "reason"}`. Every commit
is validated as hex before it is used, and the existence check is `git cat-file -t <sha>^{commit}`, which prints
`commit` for a commit that is there and nothing for one that is not. `last_completed_audit_commit(conn, project_key)`
reads the newest finished run's `base_commit` — the commit the audit ran on.

## The measurement lock

Measurement is exclusive: one measurement holds the Engine's lock, and while it does the Engine claims no new job.

- The lock is one leased row in SQLite (`engine_measurement_lock`, migration 39), taken in `BEGIN IMMEDIATE`.
- `try_acquire` succeeds when there is no row, when its lease expired, or when its holder is gone: a job that is not
  `RUNNING`, or a process that `engine.runner._process_alive` says is not alive.
- `renew` and `release` act only on the holder's own row, so a process that lost the lock can never extend or drop the
  row of the one that took it over.
- `acquire_exclusive` is the job's path: it takes the lock, then waits up to `[benchmark] lock_wait_seconds` for the
  other `RUNNING` jobs to finish, renewing its lease as it waits. It answers `acquired`, `timeout` (it released the
  lock) or `busy` (another holder has it).
- On `busy` or `timeout` the caller parks the job `WAITING` for 60 s with the reason `waiting for the measurement
  lock`, so two jobs never deadlock and a waiting job holds no slot.
- A foreground command (no job) takes the same lock with its pid; when it cannot, the measurement goes on with
  `exclusive = 0` and its evidence says the host was not exclusive.
- The Engine's recovery pass releases a lock whose holder is gone or whose lease expired, and logs
  `MEASUREMENT_LOCK_RECOVERED`. While the lock is held it logs `MEASUREMENT_LOCK_HELD` once per change, not once per
  tick.

```toml
[benchmark]
lock_wait_seconds = 600 # 30..3600; how long a job waits for the other running jobs before it parks
```

A `[benchmark]` section that cannot be read is a bad setting, never a reason to fall back to the default: `agimaestro
bench list` refuses with exit **2** and names the key, exactly as `maintenance prune` does for `[retention]`.

## How a measurement runs

`benchmarks.runner.measure(db, *, project_key, context, repo_path, head_commit, base_commit, benchmark, owner, home,
run_id=None, exclusive, seed=None, runner=None, runtime=None, clock=None, sleep=None)` measures one benchmark and
stores the row; `measure_project(db, *, project_key, names=None, owner, home, job_id=None, ...)` is the whole of one
project's measurement, under the measurement lock. Nothing here raises for a measurement problem: a benchmark that
fails, times out or does not parse is `unmeasured` with the reason, and a sandbox that cannot start is `unmeasured`
with the `SandboxUnavailable` reason.

**The image.** The context's pinned image ID — the image itself in image mode, the declared compose service's image in
compose mode — re-checked live after the runtime's Docker 28 check. With `needs_app` true the check is
`store.check_pins` against each side's exported snapshot; with `needs_app` false it is `store.check_image_pins`, the
stored image IDs alone, and the image comes from the stored declaration, so the compose file of either snapshot plays
no part in a benchmark that never joins the application's network. It is never a tag, and every call passes
`--pull never`.

**The code.** Each side (base, head) is an `export_snapshot` of its commit under
`<home>/runtime-contexts/<measurement context id>/<side>`, mounted read-only at `/work` (`-w /work`). The live working
tree is never read.

**The network.** With `needs_app` false every benchmark container runs with `--network none`. With `needs_app` true a
`Sandbox` is started for each side — the head on the head commit, the base on the base commit, both under the same
approved declaration, with `extra_containers=1` — and each side's benchmark container joins that side's network
(`--network <sandbox.network>`). Both sandboxes stay up for the whole measurement and are torn down in a `finally`. A
base compose file is never used: the sandbox re-parses the exported snapshot and refuses a mismatch with the pin,
which is the approved declaration.

**The output volume, and why the probe image prepares and reads it.** Every run gets a fresh container and a
run-scoped named volume for its output, labelled like the sandbox's resources plus `agimaestro.measurement=<id>`. The
benchmark's own image is read-only and may run as a non-root user, so it cannot create `/out/result.json` in a volume
Docker made root-owned; and it may have no shell, no `chmod` and no `cat`. The pinned `http-probe` image does both
jobs instead, with no capability and no mount of the repository:

```
run --rm --pull never --network none --cap-drop=ALL --security-opt=no-new-privileges:true --user 0 --read-only \
    --entrypoint chmod -v <vol>:/out <probe image> 1777 /out
run --rm --pull never --network none --cap-drop=ALL --security-opt=no-new-privileges:true --read-only \
    -v <vol>:/out:ro --entrypoint cat <probe image> /out/result.json
```

The volume is removed after the run, and the teardown removes any that a crash left behind.

**The benchmark container.** `run --rm --pull never --name agimaestro-bench-<id>-<side>-<n> --network ...` with the
sandbox's hardening (`--cap-drop=ALL`, `--security-opt=no-new-privileges:true`, `--read-only`, a 256 MB `tmpfs` at
`/tmp`, `HOME=/tmp`, `--pids-limit 512`, the log options, the caps), the sandbox's user rule, the snapshot read-only at
`/work`, the volume at `/out`, the labels, the pinned image ID and the argv. The program appends
`--benchmark-json=/out/result.json` for `pytest-benchmark` and `--export-json /out/result.json` for `hyperfine`; `line`
gets neither. The timeout is the benchmark's own.

**The bounded output.** The benchmark's stdout and the result file are read through a bounded reader
(`runner.bounded_run`): `Popen`, one reader thread per stream, chunks of at most 64 KB, and a stop at
`MAX_OUTPUT_BYTES + 1` bytes, with a deadline equal to the run's own timeout. A program that writes more than 4 MB is
killed at the bound and the run is `unmeasured` with the reason `the benchmark's output is larger than 4 MB` (the
result file's is `the result file is larger than 4 MB`); nothing is ever truncated, so a multi-byte character is never
cut in two. The helper `chmod`/`cat` runs go through the same reader, and the argv and stdin still come from
`sandbox.docker_argv`, so a WSL runtime passes an empty argument the way it always does.

**The caps.** Both sides get the same caps: `divide_caps(context cpus, memory, n)` with `n` = the containers alive at
once — one benchmark container, plus the started containers and the probe of each sandbox that was actually started
when `needs_app` (with no base only the head's sandbox starts, so `n` counts one sandbox, not two).

**The order.** 2 warm-up runs per side, discarded (base first, then head); then 7 pairs, the order inside each pair
from `stats.pair_order(seed)`. The seed is `secrets.randbelow(2**31)` unless it is given, and it is stored. The head's
per-iteration raw values are pooled for `p95`/`p99`. With no base only the head runs (2 warm-ups, 7 runs), and
`stats.evaluate` applies the budget alone.

**The verdict.** `stats.evaluate` with the declaration. The row stores the argv's SHA-256, both commits, the seed, all
samples, the medians, the ratio median and MAD, the budget, the status and reason, and `exclusive`.

**The teardown.** Every container and volume with `agimaestro.measurement=<id>` (by label filter), both sandboxes, and
the measurement directory, in a `finally`. The resources carry `agimaestro.context=<measurement context id>` and the
owner labels, so the existing reaper applies to them unchanged.

**The lock.** `measure_project` resolves the declared benchmarks in declaration order (the owner's entries in their
order, then the repository's), the context (none or stale: every benchmark `unmeasured` with the reason, nothing
started; `bench run` refuses a missing context with exit 2 before it gets here) and the base, then takes the
measurement lock. As a job it uses `lock.acquire_exclusive` and answers `{"status": "parked", "reason": ...}` when it
cannot, so the caller parks the job with `lock.park_waiting`; as a foreground process it uses `lock.try_acquire` and
measures with `exclusive = 0` when it cannot. The lock is released in a `finally`.

**The document.** `measure_project` returns the project, the head, the base and its reason, `exclusive`, and one entry
per benchmark, in declaration order: name, status, reason, severity, medians, ratio and measurement id.

## The storage

`benchmark_measurements` keeps one row per measurement: the benchmark's `name` and `metric`, the `unit` and `direction`
it was judged in, the `argv_sha256` of what ran, the `base_commit` and `head_commit`, the `seed`, the paired samples
and the head's raw samples, the medians, the MAD of the paired ratios, the `budget_json`, the `status` and the
`reason`, and `exclusive` (1 when the host was held exclusively). `run_id` and `finding_id` are nullable: a foreground
measurement belongs to no run, and a measurement becomes a finding's evidence only once the finding exists.

Rows are pruned by `[retention] record_days` on `created_at`, and `ON DELETE CASCADE` takes them with their run.

## The surfaces

| Surface | What it does |
|---|---|
| `agimaestro bench list [--project K] [--json]` | Read-only: per project the benchmarks and UI flows of both sources, the refused entries, the repository's approval state and the latest measurements (at most 20 per project) |
| `agimaestro bench run --project K [--name N]... [--json]` | Human-only: the plan, the typed confirmation `bench run <key>`, then the measurement in the foreground |
| MCP `agimaestro_benchmarks` (optional `project_key`) | Read-only, built from `benchmarks_document` |
| `GET /api/v1/benchmarks[?project=<key>]` | Read-only, the same document |

Approving the repository's entries is human-only and is never a tool and never a route: a request to it is a `404`,
not a refused one. `bench run` is human-only too, and it has no MCP tool and no route either. Nothing on the read
surfaces runs a benchmark.

## The audit

`PERF-BENCH` runs inside an audit when the run's resolved profile lists it in `program_checks`: `pre-release` does,
`quick-pr`, `standard` and `security-deep` do not, and a one-off `--checks +PERF-BENCH` adds it to any of them
(ADR 0017 §4). It runs right after the profile's deterministic tools, before the primary passes, and costs no model
quota.

- **A diff-scope run measures the whole project.** `PERF-BENCH` has `diff_scope = false`, so its findings are never
  filtered by the changed lines: a profile that lists the check measures the project even when its scope is `diff`.
- **What is skipped, and why.** The run records the reason in its scope, and the audit goes on:
  - `no runtime context declared`: the project has no approved context, so there is no pinned image to measure in;
  - `no benchmark declared`: neither the owner's `config.toml` nor the approved `.agimaestro.toml` declares one;
  - `the measurement lock was busy`: `measure_project` answered `parked`;
  - any other error, redacted, as the check's `error` record.
- **An audit is never held for a measurement.** A job that cannot take the measurement lock parks `WAITING` and waits
  for the other jobs; an audit does not. It skips `PERF-BENCH` for that run with the reason
  `the measurement lock was busy` and goes on, so a busy host delays a measurement, never an audit.
- **The record.** `program_check_runs` keeps one row per program check of a run (`RAN`, `SKIPPED` or `ERROR`, the
  reason and the document), the program's counterpart of `tool_runs`; `AUDIT_BENCHMARKS_RUN` is the event, with every
  benchmark's name, status, severity, reason and measurement id, plus the base, the head and whether the host was
  exclusive. The report's Scope section reads the row, so every skipped or `unmeasured` benchmark is listed with its
  reason.

### The findings

At finalization, `benchmarks.findings.upsert_benchmark_findings` turns the run's measurements into canonical E1
findings, following the tool findings' model:

- one finding per measurement whose status is `regression`, `budget_violation` or
  `regression_and_budget_violation`, with the fingerprint `(check_id, benchmark name, metric)`;
- `check_id` `PERF-BENCH`, category `performance`, evidence class `E1`, and the severity from the measurement: `HIGH`
  for a budget violation or a paired median ratio of at least 1.25, `MEDIUM` otherwise;
- **no file location**: the finding is repository-scoped, so SARIF exports it with
  `properties.scope = "repository"` and the auto-approval policy never treats it as a located fix;
- the title and the evidence are the program's own numbers and the declaration's name, metric and unit, never
  repository text: `Benchmark <name> regressed: <metric> median <head> <unit> vs <base> <unit> at <base commit short>
  (x<ratio>)` and/or `Benchmark <name> exceeds its budget <stat> <value> <unit>`;
- `findings.benchmark_evidence_json` carries the measurement's id, the base and head commits, the seed, the medians,
  the ratio and its MAD, the budget and whether the host was exclusive, and `benchmark_measurements.finding_id` is set
  to the finding's id;
- the same fingerprint seen again updates the finding (new measurement id, numbers and severity); a later full run in
  which the benchmark measured `ok` resolves it as gone, exactly as a tool hit that disappeared; an `unmeasured`
  benchmark leaves it as it is; a diff-scope run never resolves one;
- `execution_eligible` is 1 when the measurement has a base commit: the repair loop may try to fix it, and the
  recheck measures again against that base. A finding with no base (a budget violation only) is recorded
  `execution_eligible = 0`: it has no file scope and no measurement to compare a fix against, so its recommendation
  says the fix is the owner's by hand and the next audit's measurement resolves it.

**A `PERF-BENCH` finding is never auto-approved,** whatever the policy: its fix needs the owner's APPLY
(`apply_policy.finding_violations`).

## The recheck of a fix

`benchmarks.recheck.benchmark_recheck(worktree, finding, *, db_path, home, job_id=None, ...)` accepts or refuses the
fix of a `PERF-BENCH` finding by measuring again (ADR 0017 §3, "A fix is accepted"). It runs exactly where
`repair.tool_recheck` runs for a tool finding: the repair loop's fix-acceptance step, the executor's acceptance check
and the chat agent's `verify` step.

- **The scope of a fix.** `repair.allowed_files` gives a `PERF-BENCH` finding the files the regression came from:
  `git diff --name-only <base> <head>` of the measurement's own commits, run in the repair worktree (it shares the
  object store), with the secret, database and link paths removed. Test files stay, as the diff policy already treats
  them. The diff policy reads the same function, so the writer's prompt and the check never disagree; the diff
  policy's own `max_changed_files`/`max_diff_lines` limits still bound what the writer changes.
- **The commit.** The fixed worktree is captured as a commit object without moving any ref: a temporary index
  (`GIT_INDEX_FILE` in a temporary directory), `git add -A`, `git write-tree`, `git commit-tree <tree> -p HEAD -m
  "agimaestro recheck"`. The branch, `HEAD` and `git status` are untouched, and the temporary index is removed. The
  export's sanitizer removes the secret and database files from the snapshot the measurement reads.
- **The measurement.** `benchmarks.runner.measure` runs the finding's benchmark against the same base commit as the
  finding, with the captured commit as the head, under the measurement lock: a job takes it with
  `lock.acquire_exclusive` (excluding itself), a foreground caller with `lock.try_acquire` and records `exclusive = 0`
  when it cannot. A busy or timed-out lock is `BENCH_UNVERIFIED` with the reason `the measurement lock was busy`,
  never a pass. The declaration must still exist for the project, and the project must still have a runtime context.
- **The verdict.** `stats.fix_accepted(before=<the finding's measurement>, after_measurement=<the new one>)`:
  accepted is `passed`; not accepted and the new measurement is `unmeasured` is `BENCH_UNVERIFIED`; anything else is
  `BENCH_STILL_SLOW`, with the new medians and ratio in the feedback. The new measurement row is stored with
  `finding_id` set and `run_id` NULL.
- **The record.** The repair loop keeps the recheck on the attempt (`benchmark_recheck` and
  `benchmark_recheck_detail`), rolls the worktree back to the checkpoint and feeds the sentence back to the next
  attempt; the executor's acceptance check returns a failure sentence for any status but `passed`. The project tests
  and the diff review still apply.

## What this part does not do

The browser container, the axe-core asset, the crawl, the declared flows and the recheck of a UI fix are documented in
[runtime-context.md](runtime-context.md#ui-runtime).
