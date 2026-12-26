# ADR 0023: Claude Code as a top-tier worker with quota spillover, and pools too small to use

Status: accepted (2026-12-21)

## Context

[ADR 0012](0012-headless-fixes.md) §7 made the advisor's vendor the escalation of a fix and nothing else: the models of
a never-worker backend were `ESCALATION`, never a regular candidate, and `backends/claude.py` refused every read-only
dispatch, so those models could not even be probed or gated (`model_probes.read_only_dispatchable`). That was the right
answer while the Claude subscription existed only for the advisor's own turns.

Two measurements changed the picture on 2026-12-21.

- **Claude Code works.** The owner runs a Claude subscription next to the Gemini quota, and the Claude Code CLI does
  the same work the other workers do: read a repository, answer a schema, edit a file under a worktree. Keeping it
  out of the routing table wasted the one quota that is not shared with the daily audit.
- **A pool can be too small to be a worker.** `agy`'s "Claude and GPT models" pool fell from 89% to 32% in a single
  measurement run: about 3% per call, so about 35 calls per weekly window. A pool that empties after thirty-five calls
  cannot take the second pass of one audit, and nothing in the program measured that. The first answer — an absolute
  floor of 100 calls per window — measured the same pools and excluded all of them; §3 records the rule that replaced
  it as the default.

The owner's decisions of 2026-12-21 replace ADR 0012 §7's "the advisor's backend is never a regular candidate".

## Decision

### 1. Claude Code is a top-tier worker and a quota spillover

The `claude` backend's models are regular candidates, ranked like every other candidate:

- **CRITICAL and CATASTROPHIC.** Ranked by the published index, the bands, the two-call gate, the speed and the cost,
  exactly like a Gemini or a GLM candidate (`model_routing_proposals._rank`). It is the first candidate of a tier when
  it measures best there.
- **ENTRY and STANDARD.** A **quota spillover**: the best candidate of such a backend is placed directly after the
  tier's first candidate (`_place_spillover`), marked `spillover: true` in the tier's rationale and per candidate, and
  recorded in the proposal's evidence (`evidence["spillover"]`). The dispatcher (`dispatcher.dispatch`) tries it only
  when every candidate ranked above it in that dispatch was skipped or refused **for quota reasons**: a
  `QUOTA_LOW` skip (an exhausted window), a `QUOTA_RESERVED` skip (the quota reserve of ADR 0016 §2), a
  `BUDGET_EXHAUSTED` refusal (the per-job budget of ADR 0015 §8) or a `QUOTA_EXHAUSTED` answer. After any other
  outcome of a candidate above it — a transport failure, an auth error, a substitution, a structural skip — the
  spillover candidate is skipped and recorded `SPILLOVER_NOT_NEEDED`, and the walk goes on to the next candidate. So
  Claude Code is used when the Gemini weekly quota is out, never because another model broke, and it never waits for
  every other model to be empty.

The ranking and the position are a **setting**, never a name in the code:
`[policy] spillover_backends = ["claude"]` (the default). A user who empties the list gets ADR 0012 §7's behaviour
back; one who adds a backend is treated the same way. The eligibility table no longer turns those models into
`ESCALATION` (`eligibility._row`): with the policy keeping them out of regular work and the backend able to write, they
fall through to the ordinary rules and become `ACTIVE` once the gate passed. Every user-policy denial and the login
check still win.

The fix escalation keeps working (`dispatch_bridge.escalation_candidates`): an escalation dispatch offers the
snapshot's `ESCALATION` rows **and** the `ACTIVE` rows of the escalation's own backend — the advisor's, when it can
write with the file tools, the same question `eligibility.is_advisor_escalation` answers. A model of any other backend
is never an escalation candidate.

**Why the top tiers and not the entry tiers.** The Claude subscription is shared with the advisor and with the owner's
own Claude use, so the program spends it where the work is worth its price (the verification and the repairs of a
HIGH or CRITICAL finding) and only as an overflow where a cheaper quota exists. That is the owner's decision, not a
scarcity guess: nothing here measures Anthropic's rate limits.

### 2. Read-only dispatch for the `claude` backend

`backends/claude.py` gains a read-only mode, built the way the write mode is (`read_only_command`):

```
claude -p <prompt> --output-format stream-json --verbose --model <alias>
       --permission-mode default
       --allowedTools Read Grep Glob
       --disallowedTools Edit Write NotebookEdit Bash WebFetch WebSearch Task mcp__agi-maestro
       --add-dir <the request's cwd> --strict-mcp-config --no-session-persistence
```

- **Allowed:** the file tools that only read. **Disallowed:** the file writers (`Edit`, `Write`, `NotebookEdit`), the
  shell (`Bash`), the network (`WebFetch`, `WebSearch`), the subagents (`Task`) and the program's MCP server
  (`mcp__agi-maestro`); `--strict-mcp-config` without `--mcp-config` loads no MCP server at all, so no MCP tool can
  exist in the run.
- **`--add-dir` is the request's `cwd` and nothing else**, as in the write mode, and `--permission-mode default`
  pre-approves nothing beyond the allowed tools: a tool the model tries anyway is refused rather than prompted for,
  because a one-shot run cannot ask the user.
- The write mode's flags are unchanged (`--permission-mode acceptEdits`, the file tools, no shell, no web, no
  subagents, no MCP).
- Schema output and attestation are the write mode's: the CLI has no native schema output, so the object is parsed
  from the result text for the dispatcher to validate (`--output-format stream-json`), and the model is attested from
  the stream's init event (`CLI_STREAM`), a substitution being a `MODEL_SUBSTITUTED` failure.

`Capabilities.read_only_mode` becomes true (and `read_only_search`, because `Grep`/`Glob` are search tools), so
`model_probes.read_only_dispatchable` lets the claude models be probed and gated: without the read-only mode they could
never pass the two-call gate, and a model that cannot pass the gate is never `ACTIVE`.

### 3. A pool far below the largest pool of its backend is excluded

A new module, `quota_capacity`, estimates how many calls a window holds, from measurements only:

- **Per pool and window kind** (weekly, five-hour, daily, …), from `quota_samples`: the samples of one window that
  share a reset time are one instance of it, and between two consecutive samples the percentage left fell by the calls
  the dispatcher recorded in that pool in between (`model_dispatches`, which is where the probes, the gate runs, the
  research and evidence calls, and the pipeline's own dispatches all end up — `budget.record_measurement` — so a
  measurement call counts exactly like a work call). A row that sent nothing (`SKIPPED`, `BUDGET_EXHAUSTED`, the
  in-flight `PENDING` reservation) is not a call.
- **From the last 30 days**, with at least **5 calls** and **2 sample pairs**; otherwise the estimate is unknown.
- **Calls per window = 100 / percent per call.** A pool's capacity is its **longest** window: weekly, else
  30d/monthly, else daily. The five-hour window is never it — a five-hour window is a **rate limit**, not a capacity:
  it says how fast a pool may be spent, not how much a job has to live in. A pool whose longest window could not be
  estimated has no capacity.
- **Eligibility** (`eligibility._too_small_detail`, rule 6) excludes a model whose pool is measured **far below the
  largest pool of the same backend** — the pools of a backend being the `quota_pool`s its own models name — with
  `EXCLUDED` / `QUOTA_TOO_SMALL` and the measurement in the detail: "about 8 calls per weekly window, 20% of agy's
  largest pool (40) is 8". The floor is `[policy] min_relative_capacity` × that largest pool, a fraction between 0 and
  1, **0.5 by default** (0.2 until 2026-12-22, see the amendment below), and `0` turns the rule off. A backend with one pool, or one whose other pools are unmeasured,
  never meets it: the comparison needs a larger pool to compare with, and a small backend is a small backend, not a
  pool to drop.
- **The absolute floor stays, off.** `[policy] min_calls_per_window` still excludes a pool measured below it, on the
  same longest window; its default is now **0** (off), because it was the wrong default (below).
- **The free-plan rule is unchanged.** A subscription on a free plan is still `RESERVE` / `QUOTA_TOO_SMALL` by rule 5,
  which comes before rule 6.
- **Pool names are read from the CLI, never assumed.** A model's pool comes from the backend's own family map and
  the readings come from whatever the CLI prints, so an update that renames a pool leaves the two sides disagreeing and
  the rule stops measuring. A pool name no model carries is matched by family hint when only one new name can be it
  ("Gemini Models" -> "Google Gemini"), and every pair nobody can match raises the `quota_pool_unknown` warning, which
  names both sides instead of guessing.
- **The dashboard** shows the estimate next to every window — `agimaestro usage` prints "≈35 calls/window", the GUI's
  Usage screen badges it ("≈{count} calls per window", en/tr) with the measured sentence as its tooltip, and
  `agimaestro agents` appends it to the eligibility row's detail. The document carries it per window as `capacity`
  (`calls_per_window`, `percent_per_call`, `calls`, `pairs`, `detail`), `null` when the window was not measured.

**Why the relative rule replaced the absolute one as the default.** On the owner's real data the absolute floor of
100 calls per window excluded **every** `agy` model, and it could not have done anything else: a measurement call is
20-150k tokens, `agy`'s "Claude and GPT models" pool holds about **50** heavy calls per weekly window and "Gemini
Models" about **40** per weekly and about **22** per five-hour window. No pool reaches an absolute 100, and the
five-hour number is not a capacity at all. A pool of 40 next to a pool of 50 is a real pool; a pool of 8 next to one
of 50 is not, and that is what "too small" means for a backend whose pools are read side by side. The owner's numbers
are the rule's cases: 50 and 40 exclude nobody, 50 and 8 exclude the 8.

**Amendment, 2026-12-22: pools are compared in tokens, and the default is 0.5.** The 50 and 40 above were wrong as a
comparison. The "Claude and GPT models" pool had only ever run measurement calls of about 17k tokens, "Gemini Models"
whole audits of about 370k, and each counted as one call, so the pool the owner knows to be tiny measured larger than
the one that does the work. In tokens the same samples say about 1.2M and 3.8M per week. The estimate now also carries
tokens per window (from sample pairs whose calls all recorded a token count), and the rule compares tokens when both
pools have them, calls otherwise. A backend's main pool is usually also spent outside this program, which makes it
measure smaller than it is, so a fifth is too strict a line: a pool below **half** of its backend's largest is out.

The estimate is what the owner's example needed: a pool that empties after eight calls cannot take the second pass of
one audit, so the models that draw from it are excluded instead of being dispatched into an empty window.

## Consequences

- `backends/claude.py` runs read-only and write dispatch; `Capabilities.read_only_mode` is true.
- Eligibility: a `[policy] spillover_backends` backend is a regular candidate (`ACTIVE` after the gate), not
  `ESCALATION`; `ESCALATION` stays for a never-worker backend the policy does not name in that list.
- `dispatch_bridge.escalation_candidates` also offers the escalation backend's `ACTIVE` rows, so the fix escalation of
  ADR 0012 §7 still finds the advisor's backend.
- The routing proposal marks the tier's quota spillover (`rationale[].spillover`, `candidates[].spillover`,
  `evidence.spillover`); the routing table's stored format does not change, so every older table still loads: the
  dispatcher derives the marker from `[policy] spillover_backends` and the tier at dispatch time.
- The dispatcher gains `Candidate.spillover`, `SPILLOVER_NOT_NEEDED`, `is_quota_reason`/`is_quota_status`.
- Quota capacity: `quota_capacity.estimates`, `quota_capacity.calls_per_window`, `quota_capacity.below_threshold`,
  `quota_capacity.largest_capacity`, `quota_capacity.too_small_detail`, `quota_capacity.window_length`, and
  `PoolEstimate.capacity_window` (the longest window, never the five-hour one); the usage document gains
  `quota.windows[].capacity` (`USAGE_CAPACITY_SCHEMA`).
- `config.toml` gains `[policy] spillover_backends` (default `["claude"]`), `[policy] min_relative_capacity` (default
  `0.5`, `0` turns the rule off) and `[policy] min_calls_per_window` (default `0`, the absolute floor off, `0` turns it
  off too); all three are editable in the GUI's Settings screen.
- Tests: the claude read-only argv and tool lists, the eligibility rows on both sides of the rule, the proposal
  placement per tier, the dispatcher's spillover walk (quota above → used, another failure above → skipped), the
  capacity estimate (enough data, too little data, the longest window over the five-hour one, `0`), the owner's own
  numbers (50 and 40 exclude nobody, 50 and 8 exclude the 8), a one-pool backend, an unknown capacity, and the en/tr
  catalogs.
