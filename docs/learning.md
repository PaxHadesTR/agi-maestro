# Learning from decisions

[ADR 0016](adr/0016-additions.md) §5 lets the program learn from the decisions the user already makes. This page
covers the three parts that change what the user sees without a prompt: **the ranking**, **the automatic
suppression** and **the routing**.

## The channel

`decisions.channel` says where a decision came from. The server sets it from the calling context, never from the
caller's arguments:

| Channel | Who |
|---|---|
| `terminal` | the CLI, with an interactive terminal (stdin and stdout are TTYs) |
| `chat` | a registered MCP chat client, from its token's client kind |
| `gui` | the GUI's decision routes, with the GUI password where the decision is critical (ADR 0018 §3) |
| `advisor` | the advisor's own short-lived `advisor-session` token |
| `policy` | the auto-apply policy's own decisions |
| `unknown` | everything else: a CLI without a terminal, a library caller, a row written before the column existed |

Learning counts only `terminal`, `chat` and `gui`, and never a `LEGACY-*` check. A caller that passes
`actor="terminal"` to `agimaestro_save_decisions` changes nothing: the channel is the session's.

## A pattern

A pattern is `(project, check id, exact file path, similar-finding group)`. It is never a glob over many files.

The group reuses the similarity of §4: a finding joins an existing pattern's group when its similarity to the
pattern's exemplar is at or above the active provider's threshold (`MERGE_THRESHOLD`, 0.30, for the deterministic
method; `MERGE_THRESHOLD_LOCAL`, 0.80, for the local model's cosine). The exemplar is the finding's title, check and
file — never its snippet — so a code change never moves a pattern's group. The group id (`GRP-…`) is a stable hash of
the provider, its model and the exemplar, and it is recorded on the rule.

## The rule

A pattern is suppressed automatically when the user **dismissed** matching findings at least **3 times over at least
2 distinct runs** and **never applied** one, counting only the learning channels.

- A rule **expires** after **90 days** without a new matching dismissal. A new dismissal refreshes it.
- `undo` **tombstones** the pattern: the same dismissals never learn it again.
- The replay is deterministic and idempotent: every rule's counters are recomputed from the decision history at each
  finalization, never incremented, so running the pass twice gives the same rules.

## Ranking

A finding's **learned score** is the smoothed rate at which the user applied its check and its similar-finding
group:

`score = (applies + a·p) / (applies + dismissals + a)`

- `applies` and `dismissals` are the finding's own pattern's counts: its check, its exact file and its
  similar-finding group, the same pattern the rule is made of.
- `p` is the prior the pattern is smoothed toward. It is the **global prior** over every project's decisions for the
  check, `(global applies + a·0.5) / (global applies + global dismissals + a)`, and it applies **alone** until the
  project has **10 decisions** for that check. From the tenth decision on, the project's own rate for the check is
  the prior, so a pattern with no decision of its own still reads as its project's rate.
- `a` is `5`: a handful of decisions moves the score only part of the way to the observed rate, and a check with no
  decision anywhere sits at `0.5`.

Only `terminal` and `chat` decisions count, and never a `LEGACY-*` check, exactly as the suppression does.

**Where it orders.** The findings listing (`agimaestro findings`, `agimaestro_list_findings`,
`GET /api/v1/findings`), the review report's defects and its candidate items are ordered by **severity first, then
the learned score, then the existing tie-breakers** (confidence, runtime evidence, finding id). The severity is the
first key, so the score **never crosses a severity band**: a CRITICAL finding, and a finding with runtime signals,
stay in their band whatever the history says. Inside a band a higher score comes first, and §3's runtime boost stays
a tiebreaker that only ever raises a finding's position.

The SARIF document is not ordered by rank: it keeps its own deterministic order (severity, file, line, finding id),
so two exports of one run are byte-identical.

**What the user sees.** Every listed finding carries `learned_rank`:

```json
{
  "check_id": "BUG-LOGIC",
  "score": 0.956747,
  "basis": "project",
  "applies": 0,
  "dismissals": 0,
  "project_decisions": 12,
  "global_applies": 12,
  "global_dismissals": 0,
  "prior": 0.852941,
  "min_project_decisions": 10
}
```

`basis` is `global` while the global prior applies alone and `project` once the project's own rate took over, and
the counts are what the score was computed from. A project with no history reads `0.5` for every finding, so the
order it had is the order it keeps.

## Routing

Verified-fix success is aggregated by **check family** and **writer model** from `finding_repair_records`:

- one sample is one (repair row, writer) pair: every distinct model that attempted the repair in `attempts_json`
  gets one, and a row with no attempt recorded falls back to its `final_writer`;
- `status = 'VERIFIED'` is a success for the final writer only; every other writer of the row, and every writer of a
  row that gave up, is a failure. A multi-candidate cycle therefore charges the first candidate with the failures it
  caused before the fallback took over, instead of leaving it at a 100% rate forever;
- the family is the finding's check family (`finding_merge.check_family`), so `INFRA-CI-SECURITY` and
  `INFRA-CI-OTHER` share `INFRA-CI`;
- writers are compared normalized (`strip().lower()`), because the routing decision's refs are lowercased while a
  repair record keeps the writer's raw casing.

A pair with **at least 5 samples** and a **positive** success rate orders the repair candidates: a higher success rate
first, and a tie keeps the routing decision's order. A measured **0%** never jumps ahead of an unmeasured candidate —
zero and unmeasured keep their original relative order, exactly as `model_benchmarks.category_preference` treats a
0.0-measured model. A pair under 5 samples is listed as unmeasured and never moves a candidate. It is a
**measurement, not a ban**: no candidate is added or removed, and the routing decision's tier, independence and
policy are untouched. The escalation candidates of `[repair] escalate = "auto"` are ordered by the same measurement,
and the pinned escalation fallback follows that order, so a candidate that already used its `max_attempts` is never
offered again.

The table is in `agimaestro learning rules` (and `--json`), in the MCP tool `agimaestro_learning_rules` and in
`GET /api/v1/learning/rules`, under `routing`:

```json
{
  "min_samples": 5,
  "count": 1,
  "measured_count": 1,
  "pairs": [
    {
      "check_family": "BUG-LOGIC",
      "writer": "vibe:glm-5-3",
      "samples": 6,
      "verified": 5,
      "success_rate": 0.833333,
      "measured": true
    }
  ],
  "families": ["BUG-LOGIC"],
  "writers": ["vibe:glm-5-3"]
}
```

`--project` limits the rules and the tombstones; the routing table is a measurement over every project's repair
records, because a model's success on a check family is not a property of one repository.

## Applying a rule

At finalization, after the merge pass, a new finding matching an active rule is **still created**, with lifecycle
`SUPPRESSED` and `suppression_rule_id`. It is not a defect: the review report lists it in its own section, the SARIF
document carries a `suppressions` entry whose justification names the rule, and `status` counts it.

These are **never** suppressed automatically:

- any `SEC-SECRETS` finding, from the tool or from an agent;
- any CRITICAL finding;
- any HIGH finding of a `SEC-*` check or of `INFRA-CI-SECURITY`;
- a finding with runtime signals (`runtime_seen`);
- a finding of a check a repository or user rubric added, enabled or supplied text for. Findings record the source in
  `findings.rubric_source` (`user` or `repository`).

`[learning] auto_suppress` (default `true`, a strict boolean) turns the whole thing off for every project, and
`agimaestro learning disable [--project <key>]` stores the answer in the program's own `app_settings` table, which
wins over the file. `agimaestro learning enable` clears it.

## Reopening

A material change of the code at the location reopens a `SUPPRESSED` finding by the same rule that reopens a manual
dismissal: the canonical promotion compares the stored `file_blob_hash` and `evidence_hash` with the new run's, and a
change makes it `OPEN` again (`SUPPRESSED_REOPENED_MATERIAL_CHANGE`). It stays open for that run: the rule never
suppresses the evidence it just lost, so only a new matching dismissal by a human can suppress it again. Without a
change it stays `SUPPRESSED` and is not execution-eligible.

`agimaestro learning undo <rule_id>` reopens the rule's current findings **at once**: lifecycle back to `OPEN`,
`suppression_rule_id` cleared, execution eligibility restored from the finding's own verification state, and a
`finding_history` row for each.

## The commands

| Command | What it does |
|---|---|
| `agimaestro learning rules [--project <key>] [--json]` | read-only: every rule with its counters, its expiry and whether it is active, the tombstones, whether the suppression is on, and the routing table |
| `agimaestro learning undo <rule_id>` | human-only: interactive terminal, typed confirmation, refused under `AGI_MAESTRO_ROLE=advisor`, never over MCP or HTTP |
| `agimaestro learning disable [--project <key>]` | human-only: the same gate; turns the suppression off |
| `agimaestro learning enable [--project <key>]` | human-only: the same gate; turns it back on |

The MCP read tool `agimaestro_learning_rules` and `GET /api/v1/learning/rules` build from the same function as
`learning rules`, so the three never disagree. `learning undo` and `learning disable` are separate from the
repository-suppression command `suppressions` of [ADR 0014](adr/0014-audit-checks-evidence-and-profiles.md) §4.

## Retention

`learning_rules` is pruned by `[retention] record_days` on `last_dismissed_at` (or `created_at` when a rule has no
dismissal), and `learning_tombstones` by the same limit on `created_at`. A tombstone is what stops the same
dismissals learning a pattern again, so the record limit is how long an undo is remembered: raise it to keep one
longer.

## Configuration

```toml
[learning]
auto_suppress = true  # false turns the automatic suppression off for every project
```

The key is a strict boolean, and a key `[learning]` does not have refuses to load with the reason (exit **2**), like
`[retention]` and `[runtime]`: the `learning` commands validate the section before they do anything. A `[learning]`
section that cannot be read never blocks a finalization: the suppression stays off and the run's stats carry the
reason under `learning_notice`.
