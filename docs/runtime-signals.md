# Runtime signals: using the application's logs in audits

Status: wave 1 implemented ([ADR 0016](adr/0016-additions.md) §3; `INFRA-RUNTIME` is a catalog enrichment producing
no findings of its own). Wave 1 provides:

- **Sources:** `docker:<name>` (via `ci_check.docker_runtime()`), `file:<path>` (regular files only via `lstat`),
  and `command:<argv>` (argv list without a shell, cleaned environment, 60 s timeout, 50 MB / 50,000-line cap;
  shells, wrapper programs that run another program, inline-code interpreters and credential-bearing arguments
  refused).
- **Human-only setup:** `agimaestro runtime add`, `runtime remove`, `runtime exposure`, read-only `runtime list`, and
  on-demand `runtime pull` (plus a pull with a scheduled audit, once the weekly gate has decided the audit will run).
- **In-memory pipeline:** JSON, logfmt and plain-text parsing; warning/error and traceback filtering; secret and
  personal-data scrubbing; stack-trace fingerprinting (Python, JS/Node, Java/.NET) and line-template mining;
  frame-to-repository `file:line` mapping.
- **Storage & retention:** `runtime_sources` and `runtime_signatures` (migration 32), no samples by default
  (`[runtime] keep_samples = true` keeps one scrubbed 300-char sample; any other value refuses to load), pruned by
  `[retention] runtime_signature_days` (default 30).
- **Deterministic use:** `runtime_seen` priority ranking, manifest/context-pack focus, after-deploy verification
  watches (`runtime_watches`, migration 33) and per-project model exposure (`Capabilities.local`).

## Why

A static audit finds what *could* go wrong; the logs of the deployed application show what *does* go wrong. The program
uses them in three ways:

1. **Priority.** A finding that matches an error signature seen in production ranks higher, and the report says how
   often it was seen.
2. **Focus.** Stack frames are mapped to files and lines of the repository, so the audit spends its context on the code
   that fails. Less context is packed, so an audit usually costs fewer tokens.
3. **Closing the loop.** After a fix is delivered and deployed, the program checks whether the error signature is gone.
   This is weak evidence on its own (below).

It is optional per project. It does not help projects that are not deployed (libraries, CLIs) or that log nothing useful.

## Principles

- **The program reads the logs, the agents do not.** No agent gets a shell on a server or a log command. The program
  fetches the logs itself: either with a platform CLI and that CLI's own login (`docker`, `kubectl`, `coolify`), or over
  a transport the user already set up (`ssh` with their agent and config).
- **No credentials in the program** ([ADR 0007](adr/0007-trust-model.md) §6). A platform token stays in the platform
  CLI's own configuration, as agent logins do; the program only runs the CLI. A command line given by the user is
  checked before it is stored: a command that carries a credential is refused (a token or password in an argument, a
  URL or a header). The stored and logged form of every command is scrubbed.
- **Raw logs are never persisted.** They exist only in memory: they are not written to disk, temporary files, reports
  or transcripts, and the window is discarded once its signatures are extracted. A local, deterministic pipeline runs
  first:
  1. fetch a bounded window (for example the last 24 hours, with a line cap); the output of every source, the user's
     command included, is untrusted raw log;
  2. parse JSON, logfmt or plain text;
  3. scrub secrets and personal data, field by field where the format allows;
  4. keep warnings and errors;
  5. fingerprint stack traces and mine line templates;
  6. produce **signatures**: `{signature, count, first and last seen, mapped file:line, at most one optional
     sample}`. A sample is one scrubbed log line or one scrubbed stack trace, truncated.

  Only signatures are stored (with a retention period, 30 days by default), and only signatures are given to models.
- **Log content is untrusted.** Attackers control parts of it (URLs, headers, form fields):
  - **Prompt injection.** Signatures are wrapped as untrusted data, the stages that read them are read-only, and fixes
    still need human approval and an independent verifier.
  - **Poisoned statistics.** An attacker can also add or hide error lines. So counts only raise a finding's priority;
    they never lower one and never suppress one. "Signature gone after the deploy" counts toward a model's fix success
    only after several deploy cycles and only when the signature's identity is checked. It never decides alone.
- **No monitoring.** Logs are read when an audit runs and when a delivered fix is checked, never continuously.
- **Personal data.** The end users of the deployed application have not consented to anything, so:
  - the setup explains what is read and where it goes; the consent covers scheduled pulls and sending signatures to
    model providers;
  - by default only deterministic summaries reach third-party models;
  - a project can limit log use to local models.

## Priority: `runtime_seen`

A finding whose location matches a signature's mapped frame gets `runtime_seen` — the count and the last seen time —
in every place a finding is shown:

- the `findings` listing (`agimaestro findings`, the MCP `agimaestro_list_findings` tool and `GET /api/v1/findings`,
  which are the same document);
- the review report, as a **Runtime Evidence** line under the finding;
- the SARIF document, as `properties.runtime_seen`.

**The match** is one rule with one constant (`runtime_signals.usage.LOCATION_WINDOW_LINES = 3`): the same
repository-relative file, and the mapped line inside the finding's `line_start..line_end`; when the finding cites no
end line, the mapped line is within three lines of `line_start`. A finding without a file or a start line matches
nothing.

**The rank** is a tiebreaker inside one severity and one confidence: a finding with runtime evidence sorts before an
otherwise equal finding without it. A signature therefore only ever raises a finding's position. It never moves a
finding above a more severe one, never lowers another finding's rank, and never suppresses or dismisses a finding.

## Focus: the files the runtime saw failing

The mapped files are the files the deployed application fails in, so the audit reads them first:

- `generate_repo_file_manifest` lists them first, **before** its 500-entry / 48 KB cap, so a repository larger than the
  manifest still has them;
- the primary audit prompt names them in a `FILES THE RUNTIME SAW FAILING` section, wrapped as untrusted data with the
  same markers repository content uses, with the occurrence count and the last seen time of each;
- verification's context pack (`context_pack.build_pack(..., priority_paths=...)`) packs them first, so a verifier
  without read-only search tools spends its budget on the code that fails.

The section carries file names and counts only. A scrubbed template travels per candidate, and only when the project's
exposure allows it (below).

## After a deploy: the watch

A finding whose fix was delivered gets one watch per signature that matches it (`runtime_watches`, migration 33). Each
runtime pull:

1. **creates** the watches of the findings that have a delivered fix (a `VERIFIED` execution with a review commit);
2. **records the merge once.** A delivered pull request is read with `gh pr view <n> --json mergedAt,mergeCommit`
   (an unparseable `mergedAt` is not a merge); anything else is decided by git ancestry in the project repository
   (`git merge-base --is-ancestor <commit> <ref>`) against the project's real default branch only: `origin/HEAD` when
   it resolves, else the first of `main` and `master` that exists locally or on the remote. `HEAD` is never used, so
   an unmerged review branch checked out as `HEAD` does not count as merged. A repository that cannot be read leaves
   the watch unmerged: the next pull asks again, and nothing is guessed;
3. **tells every watch whether its signature was seen.** A signature seen in the pull is still present, and a
   signature that comes back clears `gone_at` (the watch resets). Presence is recorded only by a pull strictly after
   `merged_at`: for an ancestry merge `merged_at` is the merge-detection pull's own time, so that pull's 24h window
   (which still holds the pre-merge errors) never counts as presence. A signature absent from every pull since
   `max(merged_at, last_present_at)`, with at least one pull taken `[runtime] gone_after_days` (default 7) or more
   after that moment, is **gone**.

A pull that did not read every source is not recorded against the watches: a source that failed may have held the
signature, so its absence is not evidence.

While a watch is active, the audit's runtime pull runs **even when the audit itself answers `NO_CHANGES`**: the pull is
the only thing that can tell whether the fix worked. A merged fix is active until its signature is gone; a delivered
fix that is not on the default branch yet is active too, so the pull can detect the merge, but only for
`[runtime] watch_max_days` (default 60) after the watch was created, so a fix that never merges cannot keep an audit
pulling forever.

The watch is **informational evidence only**. It is shown with the finding (an **After-Deploy Watch** line in the review
report, `runtime_watch` in the listings, `properties.runtime_watch` in SARIF) and it never closes or reopens a finding.

## Model exposure

A project's `runtime_exposure` decides whether the scrubbed templates may reach a model at all. It is human-only:
`agimaestro runtime exposure --project <key> none|local|all` needs an interactive terminal and a typed confirmation,
refuses under `AGI_MAESTRO_ROLE=advisor`, and is never offered over MCP or the HTTP API.

| Value | What a dispatch may carry |
|---|---|
| `none` (default) | no template, ever |
| `local` | the templates, only for a candidate whose backend is verified loopback (`Capabilities.local`) |
| `all` | the templates, for every candidate |

`Capabilities.local` is set by the Ollama backend alone, and only when its endpoint is verified loopback (the same
check that refuses a non-loopback `OLLAMA_HOST`). No other backend sets it.

The templates are added **per candidate**, through the dispatch task's `prompt_for`, never into a prompt shared by a
mixed tier: a fallback to a remote candidate therefore never carries them. They are wrapped as untrusted data with the
same markers repository content uses, and inserted before the prompt's trusted contract, so they never get the final
word. An unknown stored value reads `none`.

## Sources, in order

1. **Command or file.** The user gives a read-only log command (for example `docker logs app --since 24h`, or
   `ssh host docker logs app --since 24h`) or a file path. It reaches any host the user can read logs from, without a
   dedicated integration. The credential check above applies.
2. **Docker / Compose**, local or through `docker context` over SSH. Membership of the `docker` group equals root on
   that host, so this route is root-equivalent: it is the fallback for Coolify hosts, not the recommended path, unless
   the host is the user's own machine.
3. **Coolify.**
   - CLI: `coolify app logs <uuid>` with `-n/--lines` (the `coollabsio/coolify-cli` README).
   - API: `GET /api/v1/applications/{uuid}/logs` with `lines`, `show_timestamps` and `service_name`.
   - Reading logs needs a token with the `read:sensitive` ability (coolify.io/docs/api/permissions), and that ability
     can also read secrets, passwords and private keys. The setup says so.
   - The least-privileged alternative is an SSH user whose sshd `ForceCommand` runs only `docker logs` for one
     container.
   - These claims were checked on 2026-11-27 against the CLI's README and the API documentation. The ADR rechecks them
     against the Coolify version in use.
4. **Sentry**: errors are already grouped and carry stack traces. They are read through the Sentry API with the
   read-only `event:read` scope, or through `sentry-cli` where it offers the command.
5. `kubectl logs` with a namespaced read-only role on `pods/log` (narrowed with `resourceNames` where possible),
   `journalctl -o json`, then platform CLIs on demand (Vercel, Fly.io, Railway, Render, `wrangler tail`).

## Configuration

```toml
[runtime]
keep_samples = false   # one scrubbed, truncated (300-char) sample per signature when true
gone_after_days = 7    # a pull this long after the merge may declare an absent signature gone
watch_max_days = 60    # a delivered fix that never merges keeps its watch active this long

[retention]
runtime_signature_days = 30   # prunes runtime_signatures (by last_seen_at) and runtime_watches (by updated_at)
```

The `[runtime]` keys are validated like `[retention]`: a value of the wrong type, and a key the section does not have,
refuses to load with the reason (exit **2**). `gone_after_days` and `watch_max_days` are whole numbers between 1 and
365.

## Dependencies

- Context packing (the phase 2 dispatcher).
- Delivery, for the after-deploy check (phase 3).
- The scheduler, for pulls with scheduled audits (phase 6).
