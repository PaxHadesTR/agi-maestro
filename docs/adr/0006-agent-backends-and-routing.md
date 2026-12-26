# ADR 0006: Agent backends and routing

Status: accepted as direction (2026-11-27). Details settled, and the per-backend model-family rows of the policy table superseded, by [ADR 0011](0011-backend-interface-and-dispatcher.md). The advisor paragraph is superseded by [ADR 0013](0013-interfaces-and-advisor.md) §1-§3 (its "cannot approve" rule stays).

## Context

- **One adapter for everything.** Every model call in v1 goes through one Antigravity-specific adapter
  (`agy_adapter.AntigravityCliAdapter`). That adapter also does routing, budget reservations and identity
  attestation from Antigravity's conversation database.
- **Two routing stacks.** The table-driven policy (`model_policy` + `model_registry`) dispatches. The
  `entitlement_router` is advisory and never dispatches.
- **Gemini only.** The model catalogue, quota reader and policies all cover Gemini through `agy` only. Some
  scaffolding exists already: `model_registry` knows several hosts and backends (`KNOWN_HOSTS`, `KNOWN_BACKENDS`,
  `discover_dispatch_backends`). Phase 2 builds on it.

## Decision

- **Backend interface.** Every agent CLI is a backend that implements one small interface:
  - `capabilities`: read-only mode, schema output, tool isolation, attestation level, session resume, web access;
  - `dispatch`;
  - `list_models`;
  - `read_quota` (it may return "unknown");
  - `attest`.

  Every backend returns one result type: status, requested and observed model, attestation level, text, structured
  output, token counts, duration, retry hint.
- **Attestation levels.** `RUNTIME_ATTESTED` (agy's conversation database), `CLI_STREAM` (the model id reported in
  the CLI's own output), `LOCAL` (local runtime), `REQUESTED_ONLY`. Reports show the level, and independence rules
  take it into account.
- **Dispatcher.** Routing, budgets and reservations, and the dispatch records move out of the adapters into one
  backend-agnostic dispatcher.
- **Discovery.** The program finds installed agent CLIs, their login state, models and quota, and the machine's
  hardware. It suggests installing a local model only if that model clears the quality floor of a task tier *and* is
  more efficient than the cheapest cloud option.
- **One router.** The `entitlement_router` is retired. The routing table is built automatically: the v1 mechanism
  (published benchmarks verified on their pages, a two-call quality gate, an evidence engine choosing the cheapest
  of the strongest, automatic approval with notices) is extended to every backend. The program's own statistics
  are added to it (rejection rate by the verifier, fix success).
- **Two independence levels.**
  - *Line-independent* is today's tested rule: another model line, both attested; different efforts of one line
    do not count. It is the minimum for a finding to count as independently verified, and phase 1 keeps exactly
    this rule.
  - *Family-independent* means another model family as well. From phase 2 the router prefers it whenever a
    second family is available, and reports show which level each finding reached.
  - Automatic approval follows the user's policy. By default line independence is enough, as in v1; the user can
    require family independence ([ADR 0001](0001-identity-and-principles.md)).
- **Policy layers.** The hard policy in code is the floor: it fails closed for unknown backend/host pairs. User
  policies from `config.toml` can only narrow it ([ADR 0004](0004-paths-and-configuration.md)). Initial user
  values for this installation:

  | Policy | Value |
  |---|---|
  | `agy` | Google models only |
  | `vibe` | DeepSeek and GLM only |
  | Flash models | not used |
  | Claude Pro subscription | never a worker; it may be the advisor |

- **Advisor.** A setup wizard lets the user pick one installed agent as the advisor, and the user can change it
  later.
  - The advisor gives in-program chat (`agimaestro ask` / `chat`, later a GUI panel).
  - It reads and drafts decisions, but cannot approve.
  - Its quota is tracked apart from the worker pool.
  - The conversation history is stored by the program.

## Consequences

- Phase 1 keeps the `agy` adapter as it is (parity first). Phase 2 introduces the interface, moves agy behind it and
  adds the other backends.
