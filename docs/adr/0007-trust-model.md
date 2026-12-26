# ADR 0007: Trust model

Status: accepted (2026-11-27); §6 amended by [ADR 0015](0015-engine.md) §6 (the notification webhook address)

## Context

v1 was built as an MCP server inside Antigravity.

- **MCP callers.** Callers get scopes from a Windows process-ancestry check (Antigravity → language server →
  python). Every other client (Claude Code, Codex, a terminal) is clamped to read-only.
- **Unwired layers.** About 10k lines of broker code were built for a stronger boundary. The hardware custody (B4:
  Windows Hello, TCB, CNG, named-pipe service) was never wired into a live path. Only `broker.security` runs, inside
  the Antigravity process-ancestry check of the MCP stdio entry.
- **Project tests.** The audited project's tests inherited the user's full environment until phase 0.

## Decision

AGI Maestro is a **single-user local program**. Its boundaries:

1. **Audited repository content is untrusted.** This covers source, comments, docs and test code, because of prompt
   injection and malicious code.
   - Audit and verification agents run read-only and isolated, or in a disposable copy when the backend has no
     read-only mode ([ADR 0001](0001-identity-and-principles.md) P4).
   - Their output is schema-validated and passes the deterministic evidence gate before it counts.
2. **Write agents work only in disposable worktrees.**
   - The program checks the resulting diff against policy: no CI or `.github/` self-approval, no secrets, size
     limits.
   - It runs the tests itself and has the diff reviewed by another model family before anything is delivered.
3. **Project tests are untrusted code.**
   - Since phase 0 they get an allow-listed environment without credentials.
   - A real sandbox comes in phase 3: a container, Windows Sandbox or a restricted account.
4. **Humans approve changes.**
   - APPLY decisions are made in the CLI and later the GUI.
   - Approval through an AI chat is an opt-in per project.
   - The advisor agent can never approve.
   - Delivery modes keep the merge with the user unless the user opted into `auto_merge` behind CI gates.
5. **MCP access is granted by a local secret, not by process ancestry.** This is built in phase 4: a per-install
   token, and a client registration that the user confirms. Every MCP client gets the same scopes for the same
   confirmation.
6. **No credentials pass through the program.** Agents use their own CLI logins. The program never asks for, stores
   or logs API keys. Output written to logs and reports is scrubbed of secrets.

The B4 hardware-custody stack is retired with the other legacy layers
([ADR 0003](0003-coexistence-and-migration.md)).

## Consequences

- The security posture is simpler and fully exercised: every remaining control is on a live path and tested.
- The same-user threat stays out of scope: code running as the user with shell access is not defended against. This
  is documented, not hidden.
