# ADR 0001: Identity and principles

Status: accepted (2026-11-27)

## Context

The project started as *Antigravity Auditor*, which has three parts:

- an MCP server that runs inside Google Antigravity;
- a weekly Windows scheduled task;
- model dispatch through the `agy` CLI only.

It audits Git repositories with AI agents, verifies every finding with a second model and applies the fixes the
user approves in an isolated worktree. It then delivers them as a branch or a pull request.

Only one platform can run it, so its limits (quota, tools, skills, MCP trust model) are the program's limits. Users
have different agents installed (Claude Code, Codex, agy, Mistral Vibe and others), and each one should get the same
program.

## Decision

The project becomes **AGI Maestro**, where AGI stands for *Agent-Governed Inspection*. It is a standalone program:

- **The program is the orchestrator.** A deterministic control plane decides which agent does which task, using
  live quota, measured quality and the user's policies. Agents are interchangeable workers with schema-bound
  outputs, not the coordinators.
- **The program has no built-in model.** It drives the agent CLIs the user already has, through their own logins.
  API keys are not required.
- **AI clients are remote controls.** Antigravity, Claude Code, Codex and others can use the program through the
  terminal (CLI) or MCP, but the program works without any of them.

### Principles

| # | Principle | Meaning |
|---|---|---|
| P1 | The workflow belongs to the program | Audit, verification, gates, approval, execution, tests, delivery, reports and state live in the program. None of them depends on an agent's skill files, chat session or MCP host. |
| P2 | Prompts and schemas belong to the program | Each task has a versioned prompt template and output schema. Backends only adapt the format (flags, tool instructions). |
| P3 | Context comes from the program | The program packs the context a task needs: file manifest, relevant excerpts, diffs, non-AI scanner output. An agent with weak tool use can then do the same work. |
| P4 | The program fills capability gaps | No native schema output: the program validates and retries. No read-only mode: the agent runs in a disposable copy. No identity attestation: a lower trust level is recorded and shown. |
| P5 | Quality is measured, not assumed | Rejection rate by the verifier, fix success, time and cost are recorded per model and drive routing. |
| P6 | No feature is exclusive to one client | Anything a chat client can do, the CLI (and later the GUI) can do. All of them call one service layer. |
| P7 | User policy has the last word | Examples: allowed model families per backend, a subscription that must never be used as a worker. The program chooses inside those limits. |

### Graded experience

Everyone runs the same program. The number of agents installed changes the level of assurance, not the
features:

| Installed agents | What runs | What the user is told |
|---|---|---|
| none | Non-AI scanners, reports, decisions, PRs | "Install an agent CLI for model-based audits." |
| one model family | The whole pipeline; verification uses another, attested model line of the same family | Findings are labelled *line-independent* (the v1 rule). Automatic approval follows the user's policy: by default it is allowed, as in v1. |
| two or more families | The full experience: cross-family verification and review | Findings are labelled *family-independent*. The router prefers this level ([ADR 0006](0006-agent-backends-and-routing.md)). |

## Consequences

- **The audit and verification protocols move into the program.** Today they are "trusted skill" files
  loaded from disk at runtime (`skills.load_trusted_skill_content`). They become versioned prompt templates in
  `agi_maestro/prompts/` (P1, P2). `skills.py` keeps only the inventory of the *audited* project's own skills.
- The Antigravity-specific concepts leave the core: project ids, Sidecars, skill directories, MCP process-ancestry
  checks, conversation-database attestation as the only trust source. They survive only inside the `agy` backend
  adapter, or not at all.
- Each phase of the roadmap ([`docs/roadmap.md`](../roadmap.md)) keeps the program usable. The Antigravity Auditor
  stays live until AGI Maestro reaches parity ([ADR 0003](0003-coexistence-and-migration.md)).
