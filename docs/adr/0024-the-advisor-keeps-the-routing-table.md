# ADR 0024: The advisor keeps the routing table

- **Status:** accepted, 2026-12-22. Replaces the synthetic gate as the entry condition of the table
  ([ADR 0011](0011-backend-interface-and-dispatcher.md) §6, §9, §10). Keeps ADR 0011 §11 (pins),
  [ADR 0023](0023-claude-code-worker-and-small-pools.md) (spillover, small pools) and
  [ADR 0013](0013-interfaces-and-advisor.md) (the advisor never approves a change to the user's code).

## Why

The table was built by hand-written rules over formats we do not control, and by a synthetic measurement. In one week
of real use (2026-12-20 to 2026-12-22) that failed in these ways, each fixed by one more rule:

- agy renamed its models, and every agy model was rejected as a substitution.
- A first install measured four models and built no table.
- The two-call gate gave almost every model 100%, so speed and cost decided, and an entry model led every tier.
- On 2026-12-22 the `claude:opus` alias answered as `claude-opus-5-5` at 12:38 and as `claude-opus-5-6` at 12:51,
  after the CLI updated itself. Nothing noticed. The published leaderboard had Claude Opus 5.6 first (65), and the
  table did not contain it, because a line called `opus` matches no published name.
- Of 77 recorded calls with a budget kind on the owner's installation, 67 measured models and 10 did real work.

The owner's requirement is that the program is automatic: after the user picks an advisor, the program keeps itself
tuned. An advisor model is already required, and choosing models from facts is a judgement it does well.

## Decision

**The program collects facts. The advisor judges. The program checks and applies. Real work teaches.**

### 1. Facts (no model call)

The facts are as old as the collection that produced them. A snapshot carries when its row was written and when its
facts were collected, and a metadata-only refresh keeps the collection time of what it copied, so a pin edit or a
proposal never makes yesterday's discovery look new. The six-hourly check also looks at the machine itself — the
executables this computer has — and collects again when that set moved, so a CLI installed, uninstalled, logged out or
moved to another plan is noticed the same day, without a model call.

`model_facts` builds one compact document from what the program already reads: every offered model, its family,
effort and exact model id, the published index, the quota left and the pool's capacity, what the model did in real
work, the pins, the spillover setting and the current table.

**The exact model id is the identity.** A ref such as `claude:opus` is only a way to call a model. The published index,
the outcomes and the check results belong to the attested id (`claude-opus-5-6`). When a ref answers with a new id, its
history does not carry over, the change is an alert, and it triggers a review.

### 2. The review (one advisor turn)

The advisor gets the facts and answers with JSON: for each tier an ordered list of models with a one-line reason, and
notes for the user. It gets no tools for this turn and no repository content. Published numbers are parsed by the
program and passed as numbers, so no web text reaches the prompt.

A review runs when something changed: a model appeared, disappeared or changed its id; a CLI appeared, disappeared,
was updated, or reports another login state or plan; the published index of an offered model moved; a table model kept
failing; the user asked; or a week passed. Triggers are collected and at most one automatic review runs per day,
except when a table model disappeared. With nothing changed, the weekly review is skipped without a call.

A review that failed or was rejected is a fact, not a silence: the job's document carries the status, the row keeps
the error and the reasons, and a `model_review_failed` warning names them with the operation that runs a review. While
the same reasons and the same advisor keep failing, the next attempt waits 1, 2, 4 and then 7 days; a new reason or
another advisor resets the count to one day.

### 3. The check (the program)

A plan is accepted model by model. A model is dropped, with a reason, when it is not offered, denied by policy, not
logged in, in a pool that is too small, or invented. The program then applies the pins and the spillover rule, keeps at
least two families in `CRITICAL` and `CATASTROPHIC` when two are available, and fills an empty tier from the fallback
ranking. A plan that leaves nothing usable is rejected and the current table stays.

An accepted plan becomes a new table version through the existing proposal path. With automatic approval on, it is
activated at once; otherwise it waits for the user. Every version keeps its reasons and can be restored.

### 4. Learning from real work

Each dispatch of an audit, a verification or a fix already records its model. The program turns them into a success
rate per exact id and kind of work, with a 30-day half-life, and adds what the pipeline learned later: a finding the
verifier confirmed or rejected, a fix whose tests passed. Quota, login and budget refusals say nothing about a model and
are not counted.

**A model that breaks is moved down at once, without the advisor.** After three failures in its last five real
dispatches, the program puts it last in its tiers and asks for a review. The dispatch that failed asks for it: once
its own `model_dispatches` row is recorded, a candidate that just crossed the threshold and is not already last in
its tiers rebuilds the table through the normal proposal path — the fallback ranking when there is no advisor — at
most once per candidate per day, and a failure of that reaction is recorded and never breaks the run.

**A new model needs no exam: its first real work is its trial.** Today a plain failure, a timeout or an answer that
breaks the schema ends the dispatch; only quota, login and availability errors move on to the next candidate. While an
exact id has no success in real work yet, every failure moves on, so a trial can cost time but never the job.

### 5. Without an advisor

No advisor, a failed turn or an invalid answer never blocks work. The fallback ranking orders by published index, then
the success rate, then cost. It is also what fills a gap in a plan.

### 6. What happens to the measurement

The probe suite and the gate stay as `agimaestro models measure`, for a user who wants numbers. They no longer decide
whether a model may work, and the weekly sync no longer spends quota on them.

## Consequences

- A new model can be in the table the day it appears, for the cost of one advisor turn.
- The table depends on the advisor's judgement. The check in §3, the demotion in §4 and the restorable versions bound a
  bad answer.
- The review spends the advisor's quota. It is one turn, normally weekly, and counts under `[budget.advisor_report]`.
