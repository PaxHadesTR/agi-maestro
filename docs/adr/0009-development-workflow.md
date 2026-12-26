# ADR 0009: Development workflow

Status: accepted (2026-11-27)

## Decision

- **One step, one branch, one pull request.** Each pull request:
  - says what changed, why, and how it was verified;
  - keeps the test suite green;
  - is reviewed read-only by a model from **another family** than its author, and the findings of the review are
    fixed or answered before merge.
- **Who merges.** The maintainer-agent merges its own pull requests once the tests are green and the cross-family
  review is clean. It summarizes every step for the owner.
- **What stays with the owner:**
  - deploying to the owner's machine;
  - persistent system changes (scheduled tasks, global configuration);
  - anything touching real repositories or accounts;
  - going public.
- **Tests.**
  - The full suite runs before every merge.
  - The legacy B4 tests (`tests/test_b4*`, four modules) are never run: they need hardware custody. They are
    deleted with the other legacy layers in phase 1, after which nothing is excluded.
  - Delegated workers never run tests; the maintainer runs them.
- **Commits.**
  - Commits use the owner's GitHub noreply identity.
  - Every push is scanned for personal data (names, e-mail addresses, local paths, private project names).
  - Commit messages are written without a byte-order mark.
- **Releases.** Released versions are tagged. Cutover from v1 follows [ADR 0003](0003-coexistence-and-migration.md).
