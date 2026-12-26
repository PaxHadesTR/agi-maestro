# ADR 0011: Backend interface, dispatcher and routing table

Status: accepted (2026-11-27). Settles the phase 2 details that [ADR 0006](0006-agent-backends-and-routing.md) left
open.

## Context

- Every model call goes through `agy_adapter.AntigravityCliAdapter`. Its `start_new_conversation` does routing,
  budget reservation, the subprocess call, attestation and the dispatch record in one method. Nine call sites use it
  (`cli.py`, `verification.py`, `remediation_replan.py`, `model_probes.py`, `model_benchmarks.py`,
  `model_research.py`, `model_evidence.py`, `model_quota.py`).
- The hard policy is keyed by `(host application, backend)` and only `(antigravity, agy)` exists. The routing table is
  stored per host and maps each tier to exactly one model.
- A model's family is guessed from its slug prefix (`gemini-`, `deepseek-`...). Vibe model names are user-defined
  aliases (`zai-glm-5-3-flash`), so the prefix says nothing reliable there.
- Independence is "another model line, both attested" (ADR 0006). The code
  (`model_attestation.verify_cross_model_independence`) requires both sides to be `RUNTIME_ATTESTED`, a level only
  `agy` reaches.

## Decision

### 1. One interface per agent CLI

A backend lives in `agi_maestro/backends/<name>.py` and implements `backends.base.Backend`:

| Member | Returns |
|---|---|
| `name` | stable id used in model refs: `agy`, `vibe`, `codex`, `claude`, `ollama` |
| `discover()` | `Discovery`: executable, version, login state, plan (when the CLI reports one), plan-dependent features, notes |
| `capabilities` | `Capabilities`: read-only mode, native schema output, search tools in read-only mode, attestation level, session resume, web access, cost reporting |
| `list_models()` | `ModelInfo` per model: ref, provider model id, **family**, line, effort, context size, price when known, the quota pool it draws from |
| `read_quota()` | `QuotaReading` per pool: percent left, reset time, source; `unknown` is a valid answer |
| `dispatch(request)` | `DispatchResult` (below) |

- **The backend resolves the family** from the provider model id it knows (Vibe's `config.toml` `name`/`provider`,
  agy's catalogue), never from the alias. An unknown family is `unknown`: the hard policy denies it and it never
  counts for independence.
- **The backend resolves the line** in one spelling (`base.canonical_line`: no effort suffix, no backend prefix, `.`
  and `_` as `-`). It also strips a hosting prefix, so one model served by two backends has one line (Vibe's
  `zai-glm-5-3` and a `glm-5.3` elsewhere are both `glm-5-3`).
- A backend only adapts the format: flags, the prompt envelope, how the answer is extracted. Prompts, schemas and
  context packing stay in the program ([ADR 0001](0001-identity-and-principles.md) P2, P3).
- `agy_adapter.py` stays the agy CLI driver. `backends/agy.py` wraps only its CLI call
  (`AntigravityCliAdapter.dispatch`), so phase 1 behaviour and its tests are kept. `start_new_conversation` keeps
  routing, budgets and records until the dispatcher takes them over (§7), and then delegates to it.
- The machine's hardware (for the local-model suggestion of ADR 0006) is read once by discovery, not per backend.

### 2. One result type

`DispatchResult` carries: `status` (`OK`, `FAILED`, `TIMEOUT`, `QUOTA_EXHAUSTED`, `AUTH_REQUIRED`, `UNAVAILABLE`,
`MODEL_SUBSTITUTED`, `MODEL_UNAVAILABLE`, `SCHEMA_INVALID`, `POLICY_DENIED`), requested and observed model with the
observed family and line, attestation level, text, structured output, input/output/thinking tokens, cost (USD, when
the CLI reports it), duration, retry hint, a session/conversation id and the raw diagnostics (exit code, scrubbed
stderr tail). Callers never parse CLI output.

- Backends map transient provider errors (5xx, connection resets) to `UNAVAILABLE`, which falls back. `FAILED` does
  not fall back. Only the dispatcher emits `SCHEMA_INVALID`.
- An answer that the requested model is no longer offered maps to `MODEL_UNAVAILABLE`, which falls back like
  `UNAVAILABLE` (2026-11-28): a withdrawn model never fails a run, and the routing table follows the withdrawal.
- Backends detect the swap signals only they can read (a CLI's own log format) and report `MODEL_SUBSTITUTED`. The
  dispatcher re-checks the observed line against the requested one, and it owns attestation and independence.

### 3. Attestation levels and independence

| Level | Source | Counts for independence |
|---|---|---|
| `RUNTIME_ATTESTED` | agy's conversation database | yes |
| `CLI_STREAM` | the model id in the CLI's own structured output; Vibe also checks its log for a silent model swap | yes (owner decision 2026-11-27) |
| `LOCAL` | a local runtime (Ollama) that ran the named model file | yes |
| `REQUESTED_ONLY` | nothing beyond the request | never |

- A detected model swap makes the attempt `MODEL_SUBSTITUTED`: it is never accepted as the requested model.
- *Line-independent*: another model line, both sides at a level that counts (`RUNTIME_ATTESTED`, `CLI_STREAM` or
  `LOCAL`), both families known. This is the minimum for a finding to count as independently verified.
- *Family-independent*: also another family. Reports show the level each finding reached and both attestation
  levels.
- *Who the author is*: the model that produced the finding. A primary candidate's authors are the run's primary model
  and every other model whose primary pass **finished** in that run, because any of them may have produced it (a
  three-pass audit can finish on two models; each pass row keeps its model's attestation, migration 54). A verifier
  must be independent of every author, and the finding's level is the weakest level over them. A single-pass run, and
  a run whose passes all used one model, has one author, as before.
- Automatic approval keeps following the user's policy: line independence by default, family independence on
  request ([ADR 0006](0006-agent-backends-and-routing.md)).
- Accepted risk: `CLI_STREAM` trusts the third-party CLI to report the model it ran. The owner accepted this on
  2026-11-27; reports show the level so a reader can weigh it.

### 4. Policy: keyed by backend, not by the calling client

- The hard policy becomes `HARD_POLICIES[backend]`. The client that calls the program (Antigravity, Claude Code, a
  terminal) does not change which models may run: no client gets more or less (P6). `host` disappears from policy
  lookups and routing tables. A migration turns the active `antigravity` table into the installation's table; rows of
  other hosts are kept as `SUPERSEDED` history. `AGI_MAESTRO_HOST_APP` is no longer read.
- Hard policy (code, fails closed):

  | Backend | Allowed families |
  |---|---|
  | `agy` | `gemini`, `claude`, `gpt` |
  | `vibe` | `deepseek`, `glm`, `mistral` |
  | `codex` | `gpt` |
  | `claude` | `claude` |
  | `ollama` | any known family (its attestation is `LOCAL`) |

- **Efficiency is measured, not written as a rule.** ADR 0006 listed "agy: Google models only" and "Flash models: not
  used". The owner clarified on 2026-11-27 that both were efficiency judgements about today's models, not principles:
  Gemini Flash was not worth its quota, and the Claude models in agy's pool have token limits too small to finish one
  audit prompt. So no model is denied by its name. Every model a backend offers is discovered and measured, and the
  eligibility table (§5) decides with a reason (`NOT_EFFICIENT`, `QUOTA_TOO_SMALL`...). A model that becomes efficient
  later (a new Flash generation, a larger quota) is picked up at the next measurement.
- User policy (`config.toml`, can only narrow) keeps only real preferences. For this installation:

  | Policy | Value |
  |---|---|
  | `claude` | The Claude Pro subscription is never a worker; it may be the advisor. The `claude` backend exists for the advisor and for other installations; here its models are `EXCLUDED` with `ADVISOR_ONLY`. |
  | any backend | A subscription on a free plan is at most `RESERVE` (§5); today this is Codex. |

  The family allow-lists of ADR 0006 are widened to the table above. Its "agy: Google only" and "no Flash" rows, and
  the exclusion of agy's Claude models, are replaced by measurement.

### 5. Eligibility: every discovered model gets a state and a reason

Discovery writes one row per `(backend, model)`:

| State | Meaning |
|---|---|
| `ACTIVE` | may be routed to |
| `RESERVE` | known and usable, but only when no `ACTIVE` candidate is left for the task and the run was started with reserves allowed (`--allow-reserve` in the terminal, or a per-project policy); decided before routing, never mid-run |
| `EXCLUDED` | never routed to, with a reason |

Reasons are codes, so the CLI, MCP and later the GUI show the same table: `HARD_POLICY`, `USER_POLICY`,
`NOT_INSTALLED`, `NOT_LOGGED_IN`, `QUOTA_TOO_SMALL`, `BELOW_QUALITY_FLOOR`, `NOT_EFFICIENT` (a stronger or cheaper
candidate covers the same tier; for local models, a cheap cloud model beats it), `ADVISOR_ONLY`, `UNMEASURED`,
`NOT_OFFERED` (the backend no longer offers this model; the row survives 30 days after the model was last seen,
then disappears — a model that returns is evaluated normally again).

- `UNMEASURED` models are never routed to; measuring them (the two-call gate) is how they leave that state.
- The rows are `base.EligibilityRow`; their defaults fail closed (`EXCLUDED`, `UNMEASURED`).
- Nothing is hard-coded per tool. A free-plan subscription, such as Codex today, is `RESERVE` with
  `QUOTA_TOO_SMALL`; the same program on a paid plan re-evaluates it at the next discovery. Plan-specific
  capabilities (for example image generation) are recorded with the discovery so the advisor and the router can use
  them.
- Plans and quotas are read from the CLIs' own commands and output, never from their credential files
  ([ADR 0007](0007-trust-model.md) §6).

### 6. Routing table: ranked candidates per tier

- The tiers stay (`ENTRY`, `STANDARD`, `CRITICAL`, `CATASTROPHIC`). Each tier holds a **ranked list** of `ACTIVE`
  candidates instead of one model, so quota exhaustion and outages fall through without a new approval.
- The router builds the list from measured and published quality, quota and the user policy, as v1 does for agy
  (published benchmarks verified on their pages, the two-call gate, cheapest of the strongest), and later from the
  program's own statistics.
- Table changes are proposed, then approved in the terminal or by the user's auto-approval policy, as in v1.
- Validation extends the v1 rule to lists: for every `STANDARD` candidate, `CRITICAL` and `CATASTROPHIC` must each
  offer a candidate on another line, so a verifier exists whichever primary ran. When a second family is discovered,
  they must also offer one from another family than that `STANDARD` candidate. A table that cannot meet this is not
  proposed, and the reason is shown.
- Scarcity (v1's Argon budget) comes from the quota pool a model draws from (`ModelInfo.quota_pool`), not from name
  patterns.

### 7. One dispatcher

`agi_maestro/dispatcher.py` owns what `start_new_conversation` does today, for every backend:

1. route: task type → tier → first candidate that passes policy, eligibility, quota and the independence rule
   against the primary model (another family first, else another line; a mixed run filters the candidates against
   every author first, §3);
2. budget reservation for scarce models (moved to phase 6 by §8);
3. `backend.dispatch`, always with a timeout;
4. schema validation; one retry with the validation error when the backend has no native schema output (P4);
5. attestation and the independence check;
6. the dispatch record (`model_dispatches`, with backend, family, attestation level, cost and duration). Text,
   errors, stderr and details are scrubbed again before anything is stored (ADR 0007 §6).

- Backends without read-only search tools (Vibe) get the file manifest and the relevant files in the prompt; the
  run's working directory is a disposable copy (P3, P4).
- Fallback: `QUOTA_EXHAUSTED`, `UNAVAILABLE`, `AUTH_REQUIRED` and `MODEL_SUBSTITUTED` move to the next candidate;
  `TIMEOUT`, `FAILED`, `POLICY_DENIED` and `SCHEMA_INVALID` after its retry do not.

### 8. After the gate: no fallback to the old agy path, no scarcity by name (2026-11-28)

The phase 2 gate passed with the dispatcher on the primary audit and the verification. Two rules follow.

**The pipeline needs a v2 routing table.**
- Every pipeline step that calls a model (primary audit, verification, remediation replanning, and later the fixes
  of phase 3) goes through the dispatcher.
- With no discovery snapshot or no active v2 table, the step stops with a clear error that names
  `agimaestro models setup`. It never falls back to the agy adapter.
- An invalid or unreadable active table is an error too, never a silent fallback. A silent fallback hides a broken
  table, and it gives the users of one CLI a different program from everyone else (ADR 0001).
- The seed table (agy only) is no longer used to dispatch.
- `agy_adapter.py` stays only as the implementation of the agy backend.

**No model name decides scarcity.**
- `is_scarce_model` (an "argon" substring), the Argon budgets of `model_budget.py` and `db.py`, and the
  `Gemini 4 Argon` quota group go away. The model they protected lost its own quota window on 2026-11-24.
- Scarcity is a property of a quota pool, and the dispatcher already reads it: an exhausted pool is skipped, and the
  router ranks by quota.
- A per-run budget (requests, tokens and cost per run, per quota pool, set in `config.toml`) is the phase 6 item
  "per-run budget". It is designed there, backend-agnostic.
- Until then, the per-backend runaway guards of `[backends.<name>]` bound every call.

### 9. Speed is part of the ranking, and an ERROR probe is retried (2026-12-20)

The fresh-install test of 2026-12-20 found three things that §6 left open. They are recorded here as a note; §6's
rules stand.

**Speed ranks after quality.** The ranking of a tier is: quality band, then the own quality (the gate accuracy in
band 2, the published index in band 1 — see §10), then speed, then tokens per call, then latency, then the ref. A candidate
whose measured median gate latency is more than **3×** the fastest candidate of its tier (`SLOW_LATENCY_FACTOR`) is
ranked behind the candidates that are not, whatever it costs: a free local model that needs ten minutes per call is
not the first choice of `CRITICAL` or `CATASTROPHIC`. A candidate without latency data is not penalized. The latency
is the median of the gate runs (`model_benchmark_runs.latency_seconds`, `measurements()["latency_median"]`), and the
rationale names it. `_cap`'s family rule is unchanged.

**The proposal reads the eligibility the run produced.** A sync probes and gates the models and then proposes, but
the discovery snapshot it started from said `UNMEASURED` for every one of them, so the proposal was `UNRESOLVED`
although four models had passed. The shared sync path now recomputes the eligibility table from the latest snapshot's
own facts (`discovery.refresh_eligibility`: no agent CLI runs again, the measured set and the policy are re-read) and
stores it as a new snapshot before the proposal.

**An `ERROR` probe is retried.** `ERROR` is an infrastructure failure (a timeout, a CLI error, an attestation
failure), not a verdict on the model, so a model whose newest probe is `ERROR` and older than **6 hours**
(`PROBE_ERROR_RETRY_HOURS`) is treated as unprobed by the next automatic run. `PASSED`, `FAILED` and
`ATTESTATION_FAILED` are verdicts and are never retried, and neither is a `MODEL_SUBSTITUTED`: the backend answered
with another known model line, and it answers the same way every time (agy's routing aliases do), so a retry only
spends the same quota again. `--reprobe` still probes it, and the `attestation_drift` alert tells the user to
re-probe after a CLI format change. An inherited line-level row follows the same rule. The probe cap and the
per-line representative order still apply.

## Consequences

- `AntigravityCliAdapter.start_new_conversation` becomes a thin call into the dispatcher with the agy backend; its
  callers move to the dispatcher one by one, with the existing tests as the guard.
- `model_registry.discover_dispatch_backends`, `KNOWN_BACKENDS`, `HARD_POLICIES` keyed by host,
  `model_policy.ModelId` and the slug-prefix family guess (`model_registry.model_family`) are replaced by the backend
  registry.
- Phase 2 pull requests, in order: (1) this ADR and `backends/base.py`; (2) agy behind the interface;
  (3) Vibe, then Codex, Claude Code and Ollama; (4) discovery, quota readers and the eligibility table, plus the
  packaged-parent warning; (5) the router and the dispatcher's independence rule; (6) statistics; (7) the gate run.

### 10. The published index ranks the model lines (2026-12-21, owner's decision)

The fresh-install test showed that the two-call gate rarely separates good models (almost every model scores 100%),
so a tie fell to speed and cost and a fast entry model led every tier. The owner decided that published results
rank the model lines:

- The program reads the Artificial Analysis Intelligence Index itself (`model_evidence.read_published_index`: the
  leaderboard page, then a line's own page), through the same pinned, public-only fetcher that verifies researcher
  scores, and maps published names to catalogue lines strictly (a differing version token is no match). These values
  are stored as program-read evidence.
- The sites publish one value per model line (its top effort), so `index_for` uses the value of the **nearest
  published effort** in `EFFORTS` order when the exact effort has none (a tie goes to the higher effort when the
  requested effort is `high` or above, the lower one otherwise), and a slug without an effort takes the line's best
  published value (`index_level` says `effort` or `line`). The index chooses the line; inside a line the gate, speed
  and cost choose the effort. A program-read value keeps the effort the page publishes, even when the catalogue does
  not offer it: it is a line fact.
- The program's own read runs on every sync with the evidence step enabled, whatever `evidence_due` and the Gemini
  quota say (it spends no model quota): only the researcher session stays behind those guards. Its numbers are
  stored as their own evidence report, so a researcher session that is not due cannot keep them out of the database.
- The bands are now: 0 a published index within the tier's tolerance of the best one, 1 published but below the band
  (ordered by the index), 2 no published index (ordered by the gate). A model with a published result always goes
  before one without. With no published result at all, every candidate is in band 2 and the gate decides as before.

### 11. The owner's pins come first, and every proposal keeps them (2026-12-21, owner's decision)

§6 says the router builds each tier's ranked list from the measurements, and §9 and §10 decide how it ranks. The
fresh-install test showed the gap: the owner knew which model should serve `CRITICAL`, and the only way to say it was
to edit a table the next measurement overwrote. The owner decided that a pin outranks the ranking, and that every
automatic proposal keeps it.

- **`[routing.pins]` of `config.toml`** holds the pins: one key per tier (`ENTRY`, `STANDARD`, `CRITICAL`,
  `CATASTROPHIC`), the value an **ordered** list of model refs. It is validated on load — an unknown tier, a value
  that is not a list, a repeated ref and a ref that does not parse are configuration errors with a clear message —
  and the program never writes it except through `agimaestro models pin`/`unpin` and the GUI's `routing.pins.set`,
  both through `config_edit` (the Settings screen's writer, with its read-back check).
- **Pins come first.** `build_v2_proposal` puts a tier's pinned refs first, in the order written, then fills the
  remaining places with the ranking of §9/§10; the cap (`MAX_CANDIDATES_PER_TIER`) and the family rule of `_cap` apply
  to those remaining places only, and a pin is never evicted (a tier with more pins than the cap keeps them all).
  ADR 0023 §1's spillover still applies to a `claude` candidate in `ENTRY`/`STANDARD` that is **not** pinned: a model
  the owner pins first is used first.
- **An unusable pin is skipped, named and reported, and the pin stays.** A pinned ref that is not in the latest
  discovery snapshot, is not `ACTIVE`, is denied by the policy, is excluded for a small pool or has no complete gate
  run is left out of that proposal, named in the tier's rationale (`pins_unavailable`, and the reason in the prose)
  and reported by the `pinned_model_unavailable` alert with the reason and its remedy. The `[routing.pins]` entry is
  untouched, so the model is used again as soon as it is usable.
- **A pin change proposes at once.** Both surfaces run the proposal after a write (`model_ops.propose_document`), and
  automatic approval (§8) activates the new table when it is on, so the table follows the pins without waiting for a
  sync.
- **The table can also be edited by hand once.** `create_manual_proposal` takes an ordered candidate list per tier
  (the terminal builds it by repeating `models proposal create --set TIER=REF` for one tier), and the GUI's
  `routing.table.apply` stores that manual proposal and approves it in the same critical operation — with a note
  that the next automatic proposal may replace it unless its models are pinned.
- **Why not a table the program writes.** A pin is a decision, and a decision that a measurement can overwrite is not
  one. Keeping the pins in `config.toml` beside the other settings means the owner can read, diff and version them,
  the Settings screen's writer validates them like every other table, and nothing in the measurement path can move
  them.
