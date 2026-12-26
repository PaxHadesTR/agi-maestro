# ADR 0014: Audit checks, evidence classes and profiles

Status: accepted (2026-12-01)

## Context

Today the primary audit is one fixed shape:

- Three hard-coded passes ("lenses") in `primary_lenses.py`: `security`, `reliability` and `correctness`.
- Every candidate goes through the same path: a second-family verification, the deterministic evidence check,
  then APPLY and the repair loop (ADR 0012).
- The only finding the program produces without a model is `CI-MISSING-001` (`ci_check.py`).

The owner wants the audit to become multi-dimensional and extensible:

- **categories:** security, code defects, logic and architecture, performance, test integrity, infrastructure,
  UI/UX;
- **profiles**, such as a quick PR check or a pre-release run, chosen interactively or through the CLI, the
  configuration or MCP;
- **project rules** (rubrics), later.

Four problems in the current code matter for this design:

1. **The category is free text chosen by the model**, for example `"INJECTION"`. Two things depend on it:
   - The auto-approval policy matches it (`categories_allow`, `categories_deny`, `apply_policy.py:247`). A
     mislabelled finding can therefore fall outside, or inside, the policy.
   - The fingerprint includes it (`db.compute_finding_fingerprint`, and its copy
     `verification._compute_finding_fingerprint_local`). The same defect found under two categories becomes two
     findings.
2. **The evidence check assumes file and line evidence.** An architecture or UX observation has none. Such an
   observation is either rejected, or the model is pushed into false precision.
3. **Every category added as a pass multiplies the cost.**
4. **Non-AI scanners, reproduce-then-fix tests and per-repository rules** are listed in roadmap phase 6. Each of
   them changes the data model of findings and runs.

Owner decisions, 2026-12-01:

1. **The main axis is the evidence class; the category is only a label.**
2. **Repository rubrics are allowed** only after the user approves them, pinned by hash (a changed file asks
   again). They may only add checks, never relax a gate. Rubrics in the user's own configuration are trusted.
3. **This work is a new phase 5, before the Engine.** The Engine and the later phases move one phase down.
4. **Advisories stay in the report.** The user may turn chosen advisories into GitHub issues; this never happens
   automatically.

The owner also accepted, as proposed in the same discussion:

- the check catalog of §2;
- the profiles of §5;
- the evidence contracts of §3;
- the decisions on tool suppressions, tool delivery, offline dependency scanning, E3 without a container, the
  `ADVISORY` verdict and E1 false positives, recorded in their sections below.

## Decision

### 1. The model: check, evidence class, profile, rubric

The pipeline keeps its stages:

1. plan;
2. discover;
3. normalize;
4. deduplicate;
5. verify;
6. report;
7. decide;
8. act.

What changes is that each stage works **per check and per evidence class**.

- A **check** is the unit of the catalog (§2). It has:
  - an id;
  - a `kind`: `check` (the default) or `enrichment` — an enrichment produces no findings of its own, so it carries
    no evidence classes and cannot be added to a `--checks` spec;
  - a category, which is a label;
  - `applies_to`: languages and file patterns;
  - its sources: tool, agent, or both;
  - the program-owned prompt text or tool rule set;
  - the evidence classes it may produce, and its default class;
  - whether it supports diff scope;
  - a cost tier.

  Checks are program data, shipped as package data. They are not code paths.
- An **evidence class** decides how a finding is verified and what may be done with it (§3).
- A **profile** is a named selection (§5): checks, pass groups, scope, discovery tier, evidence classes, budget and
  action policy.
- A **rubric** adds criteria to checks (§6).

**The category comes from the check, never from the model.**
- A pass receives the list of its checks. Every finding it returns must carry a `check_id` from that list; the
  program rejects any other value.
- The finding's `category` is the check's category.
- The model may still give a free-text `subcategory` (for example `sql_injection`). It is shown, but nothing
  depends on it.

**A check is not a pass.** A profile groups agent checks into passes, and each pass gets the checklist of its checks.
The cost grows with the number of passes, not with the number of checks. Today's three lenses are three such groups.

### 2. The check catalog

Waves mark the implementation order inside phase 5 (§8):

- **wave 1:** today's coverage moved into the catalog, plus the non-AI tools;
- **wave 2:** reproduce-then-fix and advisories;
- **wave 3:** after the runtime-context ADR.

| Category | Check | Looks for | Source | Evidence | Wave |
|---|---|---|---|---|---|
| security | `SEC-SECRETS` | keys and passwords in the tree and the git history | gitleaks + agent triage | E1 | 1 |
| security | `SEC-DEPS` | dependencies with known vulnerabilities | osv-scanner (pip-audit, npm audit as fallbacks) | E1 | 1 |
| security | `SEC-INJECTION` | SQL, shell, path, template injection, SSRF, unsafe deserialization | Semgrep + agent | E2, E3 | 1 |
| security | `SEC-AUTHZ` | authentication, authorization, tenant isolation | agent | E2, E4 | 1 |
| security | `SEC-EXPOSURE` | sensitive data in errors and logs | agent + Semgrep | E2 | 1 |
| bugs | `BUG-LOGIC` | wrong conditions, off-by-one, edge cases, state transitions | agent | E2, E3 | 1 |
| bugs | `BUG-ERRORS` | swallowed errors, missing timeouts, unbounded retries | agent (ruff as a hint) | E2 | 1 |
| bugs | `BUG-CONCURRENCY` | races, missing awaits, shared mutable state | agent | E2 | 1 |
| bugs | `BUG-RESOURCE` | leaks, unclosed handles, unbounded growth | agent | E2 | 1 |
| bugs | `BUG-DATA` | atomicity, precision, time zones, encoding | agent | E2, E3 | 1 |
| bugs | `BUG-STATIC` | definite static errors (undefined names, misplaced statements, invalid comparisons, format-string and other pylint-error mistakes) | ruff with the program's configuration | E1 | 1 |
| architecture | `ARCH-CONTRACTS` | mismatches between code, configuration, schemas, APIs and documentation | agent | E2 | 1 |
| architecture | `ARCH-STRUCTURE` | dependency cycles, layer violations, excessive coupling | import graph computed by the program + agent | E4 | 2 |
| architecture | `ARCH-RUBRIC` | project rules ("money is always Decimal") | rubric + agent | E2 | 2 |
| performance | `PERF-HOTPATH` | N+1 queries, quadratic loops over unbounded input, blocking IO in async code, unpaginated lists | agent | E2, E4 | 2 |
| performance | `PERF-BENCH` | measured slowness | benchmark in the sandbox | E1 | 3 |
| tests | `TEST-CI` | no CI configuration (today's `CI-MISSING-001`) | program | E1 | 1 |
| tests | `TEST-VACUOUS` | tests that cannot fail (no assertion, mocks asserting mocks, swallowed errors) | agent + program AST rules | E2 | 1 |
| tests | `TEST-REAL-SERVICES` | tests that reach real services or the network | agent | E2 | 1 |
| tests | `TEST-GAP` | critical paths without effective tests | agent (coverage in the sandbox) | E4 | 2 |
| tests | `TEST-FLAKY` | tests that depend on time, randomness or order | agent; repeated runs in the sandbox | E2, E3 | 2 |
| infrastructure | `INFRA-CI-SECURITY` | GitHub Actions: unpinned actions, `pull_request_target`, script injection | zizmor + actionlint | E1 | 1 |
| infrastructure | `INFRA-CONTAINER` | Dockerfiles: root user, `latest` tags, secrets in layers | hadolint + agent | E1, E2 | 2 |
| infrastructure | `INFRA-CONFIG` | compose and environment drift, missing health checks | agent | E2, E4 | 2 |
| infrastructure | `INFRA-IAC` | Terraform and Kubernetes misconfiguration, only where such files exist | checkov or trivy config | E1 | 3 |
| infrastructure | `INFRA-RUNTIME` | runtime signatures collected from the project's configured log sources ([runtime signals](../runtime-signals.md), [ADR 0016](0016-additions.md) §3); their use for ranking and focus comes with the next step; produces no findings of its own | program, scrubbed signatures (`kind: enrichment`) | — | 3 |
| ui | `UI-STATES` | missing loading, empty and error states | agent | E2, E4 | 1 |
| ui | `UI-A11Y-STATIC` | missing labels, alternative text, keyboard access | agent | E2, E4 | 2 |
| ui | `UI-RUNTIME` | real flows, visuals and accessibility in a browser | runtime context | E1 (amended by [ADR 0017](0017-runtime-context.md) §2) | 3, own ADR |

### 3. Evidence classes and their contracts

**E1, deterministic: a tool found it.**
- **Stored with the finding:**
  - tool name and version, plus its image digest or binary hash;
  - the hash of the program's tool configuration;
  - rule id, file, line and snapshot commit.

  A secret's value is never stored, only its hash and a masked form.
- **Verification:**
  - The program ran the tool itself, so the source of the finding is trusted.
  - A model triages each hit: is it real, is it test data, how severe is it? It may annotate the finding and
    lower its severity, but it **cannot drop it**. Dropping is the user's DISMISS. Repository content can mislead
    a model ("this is a test key").
- **Fix acceptance:**
  - The tool is run again on the fixed tree. The hit must be gone, and the same rule must have no new hit.
  - The project tests must pass in the sandbox (ADR 0012).
- **Secrets:** the report tells the user to revoke and rotate the key; removing it from the code does not revoke
  it. Git history is never rewritten automatically.
- **Dependencies:** a major-version upgrade is never eligible for auto-approval.

**E2, code-evidenced: today's contract, with additions.**
- **Unchanged:**
  - an independent-family verdict of `CONFIRMED` or `PARTIALLY_CONFIRMED`;
  - the deterministic evidence check: file, line range and excerpt in the snapshot; a fabricated excerpt or
    reference is rejected;
  - the remediation safety review.
- **Added:**
  - The `check_id` must come from the pass's list.
  - In diff scope, the evidence must cite at least one changed line.
  - **A new verifier verdict, `ADVISORY`:** "the concern may be real, but the code alone does not prove it". It is
    allowed only for checks whose catalog entry includes E4. The finding then moves to the advisories with the
    label "came in as a candidate, not proven".
  - For checks without E4 (for example `SEC-INJECTION`, `BUG-LOGIC`) the verdict is not offered. **A rejected
    candidate never comes back as an advisory.**

**E3, reproducible: a test proves it.**
- **The repro:**
  - A worker writes a repro test with file tools only, as in ADR 0012.
  - The phase walks the same ranked candidates as the fix cycle, up to `[repair] max_attempts` per candidate and at
    most `[repair] repro_max_candidates` candidates (default 2, valid range 1–5), moving to the next candidate at once
    when a dispatch itself fails.
  - The program runs it in the container sandbox with no network.
- **Red on the base snapshot:**
  - The test fails twice, both times through its own assertion. An import error, a collection error or a timeout
    is not red.
  - Another family confirms that the test checks the claimed behaviour. This keeps out `assert False`.
- **Pinning:** after the red run the test file's hash is pinned. A fix whose diff touches it is rejected.
- **Green after the fix:**
  - The repro passes twice.
  - The full suite has no new failure.
- **Result:** the repro test is part of the delivered change. E3 is the class best suited to auto-approval, which
  stays the user's policy.
- **Without a reachable container runtime, E3 is unavailable** and the finding stays E2. The repro is model-written
  code produced from untrusted repository context, and it never runs outside the sandbox.

**E4, advisory: an opinion with a direction.**
- **Content:**
  - the observation, the impact, the suggested direction and a rough effort;
  - what would prove it, that is, the path to E2 or E3;
  - optional file and line pointers. A pointer must pass the same deterministic evidence check as E2: an advisory
    cannot cite fabricated code either.
- **Verification:**
  - A plausibility review by another family: `PLAUSIBLE`, `NOT_PLAUSIBLE` or `DUPLICATE`.
  - A run's advisories may be reviewed in one call.
  - The ones that are not kept appear only as a count.
- **Actions:**
  - No APPLY.
  - An advisory may be kept or dismissed.
  - The user may turn chosen advisories into GitHub issues on request; this never happens automatically.
- **Noise cap:** at most 10 advisories per run, ranked by impact (configurable).
- **Promotion:** when a later run finds code evidence for an advisory, the finding becomes E2.

### 4. Deterministic tools

- **Running a tool:**
  - **Parse-only tools** (gitleaks, osv-scanner, Semgrep, ruff, hadolint, actionlint, zizmor) run with the
    program's own configuration: read-only, against the snapshot.
  - **Tools that execute repository code**, such as the repository's own eslint configuration and plugins, mypy
    plugins, pytest or coverage, run only in the container sandbox.
- **Where a tool comes from:**
  - an image pinned by digest when a container runtime is reachable (the image must already be present; `agimaestro tools pull` downloads it on the user's request; a run never pulls);
  - otherwise a binary on `PATH`;
  - otherwise the check does not run, and the report says so in its scope section.

  The program never installs a tool. (One exception, [ADR 0016](0016-additions.md) §4: with the user's consent,
  the local runtime and model for embedding-based matching.)
- **Repository suppressions are ignored:** `.gitleaks.toml` allowlists, `gitleaks:allow`, `nosemgrep`,
  `.semgrepignore`, and ruff settings in `pyproject.toml` (ruff runs with `--isolated`).
  - Hits suppressed by the repository do not become findings. The report shows their count ("the repository
    suppresses 4 matches").
  - The user may approve a repository's suppression file. The approval is pinned by hash, like a rubric (§6).
- **osv-scanner runs offline:** the program downloads the OSV databases, and the scan runs locally. The dependency
  list of a private repository never leaves the machine.
- **Normalization:** tool output becomes the common finding schema, with the tool's rule id kept as evidence.

### 5. Profiles

**A profile never relaxes a gate.** A faster profile runs fewer checks over a narrower scope. Every finding it
reports still passes the same verification, evidence check, APPLY rules and auto-approval policy.

| | `quick-pr` | `standard` | `pre-release` | `security-deep` |
|---|---|---|---|---|
| Purpose | a quick look at a branch's change | the weekly audit | a broad run before a release | a deep security run |
| Scope | diff | whole repository | whole repository | whole repository |
| Checks | `SEC-SECRETS`, `SEC-INJECTION`, `SEC-EXPOSURE`, `BUG-*`, `BUG-STATIC`; `SEC-DEPS` when a lockfile changed | every wave 1 check, tools included | every available check | `SEC-*`, `INFRA-CI-SECURITY`, `INFRA-CONTAINER`, `BUG-ERRORS` |
| Agent passes | 1 (security + bugs) | 3: security / reliability / correctness with contracts, tests and UI states | 4: the three of `standard` + one advisory pass (architecture, performance, test gaps, accessibility) | 3: injection and taint / authorization and isolation / secrets, exposure, dependencies and CI |
| Discovery tier | entry | today's routing | today's; HIGH and above verified at the frontier tier | frontier |
| Evidence | E1, E2 | E1, E2 | E1–E4; E3 for HIGH and above | E1–E3 |
| Time target | ~10 min | ~30 min | ~90 min | ~60 min |
| Action | report + APPLY | report + APPLY | report + APPLY; repro first for E3 | report + APPLY; repro first for E3 |

- **The program's own checks:** `standard` and `pre-release` run `TEST-CI`, and `pre-release` also runs `PERF-BENCH`
  and `UI-RUNTIME` ([ADR 0017](0017-runtime-context.md) §4). `quick-pr` and `security-deep` run none of the three. A
  one-off `--checks +ID` adds a check the program runs itself to the run's program checks, and a check an agent can run
  to a pass; a check with both sources is added to both.
- **Changes to `standard`:**
  - `standard` reproduces today's behaviour with the wave 1 tools added. The tools cost no model quota and run in
    seconds.
  - Runs recorded before this ADR count as `standard`.
- **Diff scope:**
  - **The base:**
    - On a branch, the diff is against the merge base with the default branch, which is what a pull request
      shows.
    - On the default branch, it covers the commits since the last completed audit. This also delivers the
      roadmap's incremental audit.
  - **What the model sees:** it may read the whole repository, because a change can break a caller elsewhere.
  - **What is reported:** a diff-scope finding must cite at least one changed line. Older problems in unchanged
    code are reported only as a count.
- **Budget:**
  - A share of the budget is reserved for verification.
  - When the time target is reached, no new discovery pass starts, and every candidate already found is still
    verified.
  - The report lists the checks that did not run.
- **Custom profiles:**
  - Defined in the user's configuration as `[profiles.<name>]`. With `extends = "standard"`, only the differences
    need to be listed.
  - Each project has a default profile, which the scheduled weekly audit uses.
- **How a profile is chosen:**
  - CLI: `--profile` and a one-off `--checks +PERF-HOTPATH,-UI-STATES`;
  - MCP: a `profile` argument of `agimaestro_audit_now`;
  - a wizard on a TTY;
  - the configuration: `[audit] default_profile` and the per-project default.
- **What a run records:** the profile name and the hash of the resolved profile. The report gets a **Scope**
  section listing:
  - the checks that ran;
  - the checks that did not run, with the reason (tool missing, budget, no matching files);
  - the scope;
  - the counts of out-of-diff findings and repository-suppressed hits.

### 6. Rubrics

- **Rubrics in the user's configuration** are trusted. A rubric is attached to one or more checks and adds
  criteria to their prompt text.
- **Repository rubrics** (`.agimaestro.toml`) are repository content, and therefore untrusted.
  - **Approval:** the program shows them to the user and uses them only after approval. The approval is pinned by
    the file's hash; a changed file asks again. MCP refuses this approval, like every human-only step (ADR 0013).
  - **They can only add:**
    - A repository rubric may add criteria or enable more checks.
    - It cannot disable a check, lower a severity, suppress a path, skip verification or change a policy.
    - The program rejects any such entry and reports it.

### 7. Data model and compatibility

- **Findings and candidates** gain `check_id`, `evidence_class` and `subcategory`. `category` becomes the check's
  category.
- **Runs** gain `profile`, `profile_hash`, `scope` (`full`, or the diff base commit) and `budget_seconds`.
- **E1 evidence** is stored per finding: tool, version, digest, configuration hash, rule id.
- **E3 evidence** is stored per finding: the repro path, its pinned hash, and the red and green results.
- **The fingerprint no longer includes the category.** It is computed by one function instead of today's two
  copies. This changes the fingerprint of every old finding, so the migration recomputes the fingerprints of open
  findings and keeps a mapping, so that an old finding matches its new counterpart instead of reappearing as new.
- **Old findings:** `check_id` is mapped from the lens or category where possible. Otherwise it is
  `LEGACY-<lens>`, with `evidence_class` `E2`.
- **The auto-approval policy:**
  - It gains `checks_allow`, `checks_deny` and `evidence_classes`, which default to `E1, E2, E3`. E4 is never
    eligible.
  - Existing `categories_allow` and `categories_deny` values are matched against the new category keys.
  - An unknown value in `categories_allow` matches nothing, so the policy fails closed. An unknown value in
    `categories_deny` is reported as a warning.
- **The report** has separate sections for defects (E1–E3), advisories (E4) and scope.

### 8. Roadmap and order

This becomes **phase 5, "Audit checks and profiles"**. The Engine moves to phase 6, the additions to phase 7 and the
GUI to phase 8. From the old additions phase, this phase takes:

- the non-AI scanners;
- the incremental audit (diff scope);
- reproduce-then-fix;
- per-repository rules.

Runtime signals, the dashboard, SARIF, embedding-based matching and learning from decisions stay in the additions
phase.

Earlier ADRs (0005, 0010, 0011) and code comments say "phase 5" for the background service and "phase 6" for the
additions. They mean the Engine phase, now phase 6, and the additions phase, now phase 7. The code comments are
renamed with step 2.

Phase 5 pull requests, in order:

1. this ADR and the roadmap change;
2. the catalog and profiles as data: today's three lenses become `standard`'s three passes with no behaviour
   change; the category comes from the check; one category-free fingerprint function with its migration;
3. evidence classes in the schema, the report sections and the auto-approval policy fields;
4. profile selection from the CLI, MCP, the configuration and the TTY wizard; diff scope; budget;
5. the tool runner (digest-pinned images, `PATH`, the scope report, ignored suppressions) with gitleaks,
   osv-scanner (offline), Semgrep (program-owned rules), ruff, zizmor and actionlint;
6. the E4 path: the advisory pass, the `ADVISORY` verdict, the plausibility review, the cap, issue export on the
   user's request;
7. E3: repro first in the container sandbox;
8. rubrics: the user's first, then approved repository rubrics and suppression files;
9. per-category measurement fixtures, so that routing can measure model quality per category;
10. the gate run.

Wave 3 (`PERF-BENCH`, `INFRA-IAC`, `INFRA-RUNTIME`, `UI-RUNTIME`) waits for a separate runtime-context ADR, and may
land in a later phase.

**Gate:** on the gate project:

- a `standard` run finds at least what today's three lenses find there (no lost coverage) and adds the wave 1 tool
  findings;
- a `quick-pr` run on a branch reports only diff-scope findings;
- a `pre-release` run reports defects and advisories in separate sections, with a correct scope section;
- an E3 finding reaches a pull request through repro first, red then green, run by the program;
- a repository rubric that tries to relax a gate is refused.

## Consequences

- **New package data:** `checks/` (the catalog) and `profiles/` (the built-in profiles).
- **Configuration** gains `[profiles.<name>]`, `[audit] default_profile`, `[tools]` (image digests, the OSV
  database location) and `[rubrics]`.
- **The primary audit** builds its passes from the resolved profile. `primary_lenses.py` becomes the `standard`
  profile's data.
- **Verification** picks the contract by evidence class. The evidence check is reused for E2 and for E4
  pointers.
- **The MCP and CLI** gain the profile selection, the scope in `get_status` and the advisory issue export. The
  export is a user request, never automatic.
- **Model measurement** gains per-category fixtures (step 9). Until then, routing per category uses today's
  per-severity tiers.
- **The cost of a run** depends on its profile. `standard`'s cost stays at today's level plus the model-free
  tools.
