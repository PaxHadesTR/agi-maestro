# ADR 0003: Coexistence with the Antigravity Auditor and migration strategy

Status: accepted (2026-11-27)

## Context

The Antigravity Auditor (v1) is in daily use: weekly audits, verified findings, fixes delivered as pull requests. A
rewrite that stops it for weeks, or a migration that touches its database, puts real work at risk.

## Decision

- **Strangler, not big bang.** AGI Maestro starts from the v1 code and history (this repository was created from it)
  and changes it in small steps. Every step is a branch and a pull request, and the tests stay green. Nothing is
  rewritten from scratch unless a step requires it.
- **v1 stays live until parity.** v1 keeps running from its own install and database. AGI Maestro uses its own data
  directory ([ADR 0004](0004-paths-and-configuration.md)) and works on a *copy* of the v1 database
  ([ADR 0005](0005-database-and-migrations.md)). It never writes to the v1 install.
- **Parity gate.** Models are not deterministic, so parity means *comparable*, not identical. It is checked on one
  named project, from AGI Maestro's own data directory:
  - the run goes through the same pipeline states (primary passes, verification, finalization, review);
  - every candidate passes the same deterministic gates (schema, evidence gate, independence check, duplicate
    merge, remediation review);
  - the report, the decisions and the delivery (branch or PR) behave as in v1;
  - the imported v1 database opens, migrates and keeps its findings and decisions.

  Cutover then follows a written plan: final v1 import, scheduled task switched, v1 install kept as a rollback.
- **Remove legacy layers instead of porting them.** These are imported but not needed by any live path, or kept
  only for the Antigravity trust model:
  - the broker service and its Windows hardware custody (B4: Windows Hello, TCB, CNG; see [ADR 0010](0010-platform-support.md));
  - the adaptive MCP gateway;
  - the advisory entitlement router;
  - runtime discovery;
  - application adapters;
  - the Sidecar / AgentAPI dispatch path.

  They are deleted from the tree and remain in the git history and in the v1 repository. Anything needed later is
  rebuilt to the new design (for example agent discovery in phase 2, token-based MCP access in phase 4).

  This is not a plain directory delete. Two of these layers sit on live paths, and the same pull request edits these
  call sites:
  - `mcp_server.main()` serves MCP through `application_adapters.stdio_entry`, which imports `broker.security`,
    `mcp_gateway` and `runtime_discovery`. It switches to the gateway-free `MCPStdioServer` that already exists in
    `mcp_server.py`.
  - `verification.py` and `cli.py` import `agentapi` at module level, and `db` imports `verification`. The small
    `is_valid_conversation_id` helper moves to a validation module; the Sidecar / AgentAPI dispatch path is removed.
  - Three helpers are kept and moved: `runtime_discovery.redaction` (secret scrubbing used by delivery, CI checks,
    reports and verification), `broker.checkpoint` (safe relative paths, checkpoint restore used by the executor) and
    `mcp_gateway.protocol_adapter.to_wire_json_schema`.
  - The `broker_client` branches and the `*_broker` function variants in `verification`, `executor`, `review`,
    `mcp_server` and `db` are removed. They never run, because `broker_client` is always `None`.
  - Their test modules are deleted in the same pull request: the `test_b4*` tests, the broker tests, and the tests
    of the entitlement router, MCP gateway, runtime discovery, application adapters and next22e stdio. Mixed test
    modules lose only their broker-variant cases.
- **The v1 repository goes into maintenance mode.** It receives only fixes needed while v1 is still live. This
  clone keeps it as the `upstream` remote, with pushes disabled.

## Consequences

- During phase 1 the separate **v1 install** keeps serving Antigravity. AGI Maestro is exercised through its CLI, its
  gateway-free MCP server and its tests.
- Two installs exist side by side for a while. Their data directories, scheduled tasks and locks are separate, so
  they cannot interfere.
