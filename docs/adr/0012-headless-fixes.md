# ADR 0012: Headless fixes

Status: accepted (2026-11-29)

## Context

Phase 3 of the [roadmap](../roadmap.md) makes AGI Maestro fix what it found. Its gate: a fix reaches a PR without
any chat agent, and delivery behaves as in v1.

Most of the machinery exists already:

- **Before the edit:**
  - **Approval.** APPLY decisions, the human TTY authorization and the opt-in auto-apply policy issue an execution
    token (`db.authorize_execution`, `apply_policy.py`).
  - **Isolation.** `executor.start_isolated_execution` creates a detached git worktree per execution, sanitizes it
    (symlinks, secrets, `.venv`), records crash-safe worktree operations and keeps per-finding checkpoints. What
    git tracks is only hidden from the agent, never deleted: `restore_sanitized_tracked_paths` puts the tracked
    secret/database files and the tracked links that leave the repository back from `HEAD` before the tests and
    before every commit, so the delivered branch never carries their deletion. A tracked link whose target stays
    inside the repository is kept as it is.
- **After the edit:**
  - **Diff checks.** `executor.verify_red_team_diff` checks a finding's diff: not empty, no secret or database files,
    no symlinks, scope limited to the finding's files and tests, no secret or destructive patterns.
  - **Tests.** `ci_check` detects and runs the project's tests with an allow-listed environment, a timeout and its own
    process group. This is not a sandbox (ADR 0007 §3). Detection covers Python (pytest, or `unittest` when the
    project has tests and no pytest at all), Node (`npm`/`pnpm`/`yarn`/`bun` `test`, by lockfile), Go (`go test
    ./...`), Rust (`cargo test`), .NET (`dotnet test`) and Java (`mvn test`/`gradle test`, wrapper first), in that
    order after Python and Node. `unittest` starts in `tests/` or `test/` when that folder is no package. Only one
    stack is run: the result's `note` names any other stack that has tests. A tool neither installed here nor provided
    by a container image is `not-detected` with a readable reason, never a command that is bound to fail.
  - **Delivery.** `finalize_isolated_execution` makes the local review branch. `auto_delivery` pushes it, opens the PR,
    waits for CI and merges in `auto_merge` mode behind its blockers. `checkout_sync` keeps the checkout current.

What is missing is the editor:

- In v1 the Antigravity chat agent edited the worktree. `execute_approved_findings` takes a `remediation_fn` callback
  that nothing passes.
- Every backend refuses write dispatch (`POLICY_DENIED`, "arrives in phase 3").
- The red-team checks have no size limit.
- The auto-apply policy's `paths_deny` and `max_changed_files` are checked only after delivery.
- No second model reviews the diff.

Owner decisions (2026-11-29):

- **Project tests run in a container when Docker is reachable.** WSL's Docker counts. The container has no network
  and sees only the worktree. Without Docker the tests run with today's protection, and the report says so.
- **The fixing agent gets file tools only.** It has no shell; the program runs the tests and feeds failures back.
- **Writers are the regular workers the eligibility table allows.** The advisor's vendor's agents may also write when
  needed, "just as Claude steps in when agy and Vibe cannot solve a problem": never as a regular candidate, only as an
  escalation.

## Decision

### 1. One repair loop, in the program

`agi_maestro/repair.py` provides the `remediation_fn` that `execute_approved_findings` and the MCP execution flow
call, one finding at a time, inside the execution's worktree:

1. **Baseline.** Before the first finding of an execution, run the project's tests on the unchanged worktree and
   record the result. A test that already fails is not blamed on a fix.
2. **Write.** Dispatch a `REPAIR` task through the dispatcher with `read_only=False` and `cwd` set to the worktree.
   - The prompt carries the verified finding: claim, evidence, accepted remediation plan, acceptance criteria and
     test plan.
   - It also carries the files the fix may touch, and the previous attempt's failure (§4) when there is one.
   - The answer is a schema-checked summary: files changed and why. The edit itself is what the worktree holds
     afterwards.
3. **Check.** `git diff` of the worktree against the finding's checkpoint goes through the diff policy (§3). A
   violation rolls the worktree back to the checkpoint (`rollback_finding_checkpoint`).
4. **Test.** Run the project's tests (§5) and compare them with the baseline. Any test that passed in the baseline
   and fails now is a regression, and so is an after-outcome worse than the baseline's (`PASSED` < `FAILED` <
   `ERROR`/`TIMEOUT`): a run that no longer completes broke the test run. A baseline that could not complete
   (`ERROR`, `TIMEOUT`) or that had no command is not compared; a baseline that failed without naming its tests
   leaves the comparison inconclusive, and the attempt's record says so.
5. **Review.** Dispatch a `DIFF_REVIEW` task (§6) to a model independent of the writer.
6. **Accept or retry.** A clean diff, no regression and an approving review commit the finding, as `action="verify"`
   does today. Otherwise the worktree is rolled back and the loop tries again with the reason as feedback.
   - At most `[repair] max_attempts` (default 2) per candidate model.
   - The dispatcher then moves to the next candidate, and finally to escalation (§7).
   - A finding that no attempt fixes stays OPEN with the reasons recorded; the execution continues with the next
     finding.

The chat-agent flow (`auditor_update_finding_execution` over MCP) stays available. Both flows end in the same
`verify_red_team_diff`, commit and finalization code.

### 2. Write dispatch: file tools only, confined to the worktree

`DispatchRequest(read_only=False)` means: the agent may read and edit files under `cwd` and nothing else.

- **No shell, no network, no subagents, no MCP.** Each backend maps this to its own CLI switches, and its
  `Capabilities.write_mode` says whether it can enforce it:
  - **agy:** its file tools, behind the orchestrator-style tool gate that denies shell, web and paths outside `cwd`
    (how the gate is installed and checked: [ADR 0026](0026-ready-for-a-first-time-user.md) §2).
  - **Vibe:** `--enabled-tools read_file --enabled-tools write_file --enabled-tools edit` with `--workdir`.
  - **Codex:** `--sandbox workspace-write` with network off.
  - **Ollama:** no tools. The program applies the unified diff it returns.
  - **Claude Code:** `--allowedTools` limited to the file tools and `--add-dir` limited to the worktree.
- A backend that cannot enforce file-only writing reports `write_mode = NONE` and is never a write candidate.
- The program never trusts the confinement alone. After every attempt it re-runs
  `sanitize_and_verify_worktree_isolation` and checks the diff, and it compares the main checkout and the program's
  own data directory against their state before the attempt.
- Attestation and independence work as for read tasks (ADR 0011 §3). The writer's attested model is recorded on the
  finding's execution.

### 3. Diff policy before commit

`verify_red_team_diff` keeps its checks and gains:

- **Size limits:** `[repair] max_changed_files` (default 5) and `[repair] max_diff_lines` (default 400) per finding.
- **The auto-apply policy's `paths_deny` and `max_changed_files` before commit** for auto-approved executions, not
  only as a warning after delivery.
- **No changes to test configuration that would skip tests:** pytest/npm config, CI files, `conftest.py` collection
  hooks. Adding or changing a test is allowed; deleting a test or adding a skip marker is not. This prevents "the test
  passes because it no longer runs".

### 4. Feedback

A failed attempt's feedback lists the policy violation, the failing tests with a bounded, redacted output tail, or the
review's objections. Raw test output never goes to a model unredacted (ADR 0007 §6).

### 5. Project tests in a container when Docker is reachable

`ci_check` gains a container runner.

- **Detection.** Docker is reachable when the `docker` CLI answers on the host, or inside the default WSL distribution
  through `wsl.exe docker`.
- **Container.** The worktree is mounted read-write at `/work` and nothing else is mounted. Network is `none`, the
  user is non-root, memory, CPU and pids are limited, and the configured test timeout applies.
- **Image.** The project's own image if it names one (`project_settings.test_image`). Otherwise the stack's
  official image from one table chosen from the detected test command (`python:<version>-slim`,
  `node:<version>-slim`, `golang:<version>-alpine`, `rust:<version>-slim-bookworm`,
  `mcr.microsoft.com/dotnet/sdk:<version>`, and for Java the Maven/Gradle image that ships the build tool), with
  the version the manifest names and otherwise a current default. A Java wrapper (`./gradlew`, `mvnw.cmd`) runs as
  the image's own `gradle` or `mvn`, because the container has no network to download the wrapper's distribution. A
  Python `src/` layout gets `/work/src` on `PYTHONPATH`, so `python -m pytest` from `/work` imports the package.
  Dependencies are installed
  from the project's lock or requirements files in a cached layer, the only step with network. A `pyproject.toml`
  project's declared dependencies (`[project].dependencies` and the `test`/`tests`/`dev` extras) are written to a
  generated requirements file, because the build context holds no sources for `pip install .`; a Poetry/PDM project
  without a `[project]` table falls back to the process runner instead of guessing. A Node image points `NODE_PATH`
  and `PATH` at `/deps/node_modules`, so the tests in `/work` see the installed dependencies.
- **Without Docker** the current runner is used, and the execution's test result records `isolation: "process"`
  instead of `"container"`. The report and the PR body show it.

### 6. Cross-family diff review

`DIFF_REVIEW` is a read-only task.

- **Inputs:** the finding, the accepted plan, the diff, and the test results (baseline against after).
- **Answer:** `approve` / `changes` / `reject`, with reasons and file:line.
- **Reviewer:** the dispatcher gets `primary=` the writer's attested model and `required_independence=FAMILY`, falling
  back to `LINE` only when no other family is eligible. The execution then records that the review was
  line-independent only, and auto-apply refuses such fixes unless the policy allows single-model findings.

### 7. Escalation: the advisor's vendor

> **Note, 2026-12-21.** [ADR 0023](0023-claude-code-worker-and-small-pools.md) §1 replaces this section's "the
> advisor's backend is never a regular candidate": a backend named in `[policy] spillover_backends` (`claude` by
> default) is a regular candidate — ranked normally in CRITICAL and CATASTROPHIC, and the ENTRY and STANDARD tiers'
> quota spillover — while the escalation itself keeps working: an escalation dispatch reads that backend's `ACTIVE`
> rows too. `ESCALATION` stays for a never-worker advisor backend the policy does not name in that list. ADR 0023 §2
> also gives the backend a read-only mode, so its models can be probed and gated.

A new eligibility state `ESCALATION`.

- **Who.** Models of the advisor's family on backends the user's policy keeps out of regular work (today
  `never_worker = ["claude"]`) are `ESCALATION` instead of `EXCLUDED/ADVISOR_ONLY`, when they can write (§2).
- **When.** They are never ranked with regular candidates. The repair loop may use one only after every regular
  candidate failed a finding. Until phase 4 the decision is the user's `[repair] escalate = "ask" | "auto" | "never"`
  (default `"ask"`, which leaves the finding for the user with the command to run). From phase 4 the advisor decides
  within that setting.
- **Rules.** An escalated fix goes through the same diff policy, tests and cross-family review. The review must be
  independent of the escalated writer.

### 8. Delivery parity

Delivery stays `auto_delivery` as it is: states, events, merge blockers and CI wait. A repaired execution must produce
the same `execution_runs` states and `DELIVERY_*` events as a chat-agent execution. The phase 3 gate compares them on a
named project.

### 9. Records

Every attempt is a `model_dispatches` row: task type, writer or reviewer, backend, family, attestation, cost. The
execution records per finding the attempts, the final writer, the reviewer, the review's independence level, the test
isolation, and the regression comparison.

### 10. Delivery of headless executions

`execute_approved_findings` (the headless path) and `finalize_isolated_execution` (the MCP path) end in the same
private finalization: the stale-snapshot checks, the per-finding revalidation, the "undecided findings keep the run
PARTIAL" rule, the local review branch, the auto-approval limits, the control-plane test run, the worktree removal
and the queued delivery. The headless path keeps only its own integration test and quarantine step before it, and
its result carries the same `review` dict (with `review["delivery"]` and `review["tests"]`) the MCP path returns.
No verified finding means no branch, as before.

An execution finalized by an earlier version has its fixes committed in a worktree that still exists but no review
branch. `agimaestro execute-approved --project <key> --deliver-exec <exec_id>` delivers it: it runs only the
delivery part of that finalization, needs no new approval (the human approval of that execution already covers
these exact fixes) and never re-runs the repair loop. It refuses, changing nothing, unless the execution belongs to
the project, is `COMPLETED` or `PARTIAL` with no `review_branch`, its worktree still exists, is clean and holds at
least one commit on top of the execution's `base_commit`, the repository's HEAD is still that `base_commit`, and
every finding the execution recorded `VERIFIED` is `RESOLVED` with a `finding_history` row whose reason is
`VERIFIED_IN_ISOLATED_WORKTREE (<exec_id>)`. `--deliver-exec` is mutually exclusive with `--approval-token`,
`--start-only` and `--escalate`.

## Consequences

- Backends implement write dispatch and report `write_mode`.
- `TaskType` gains `REPAIR` and `DIFF_REVIEW`.
- `config.toml` gains `[repair]` (`max_attempts`, `max_changed_files`, `max_diff_lines`, `escalate`,
  `repro_max_candidates`).
- Eligibility gains `ESCALATION`.
- `ci_check` gains the container runner.
- Phase 3 pull requests, in order:
  1. this ADR;
  2. write dispatch in the backends, with `write_mode`;
  3. the diff policy before commit;
  4. the container test runner;
  5. the repair loop with baseline, tests and feedback;
  6. the cross-family diff review;
  7. escalation;
  8. the gate run with delivery parity.
