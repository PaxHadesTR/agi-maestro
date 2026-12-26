# The runtime context

[ADR 0017](adr/0017-runtime-context.md) §1 gives the program a way to start the repository's own application, inside
the container sandbox, so `UI-RUNTIME` and `PERF-BENCH` can reach it. This page documents the declaration side — what
the owner declares, how the compose file is read, what the pins are, and what the surfaces answer — and the sandbox
itself: the snapshot export, the hardened start, readiness, the application's own logs, teardown and the reaping of
orphans. `UI-RUNTIME` and `PERF-BENCH` use it; the human-only `agimaestro context check` command exercises it on
its own.

## The declaration

The human-only command `agimaestro context set --project <key>` declares how to start the application, in one of two
forms.

**`--image IMAGE --argv ... --port N`** runs an argv in a local image.

- The image defaults to the project's `project_settings.test_image`; when neither is given the declaration is refused.
- The argv is required and non-empty. The ADR applies only the credential rules to the start argv, so no other command
  rule is applied here.
- The port is required and is 1 to 65535.
- `--env KEY=VALUE` pairs are explicit and non-secret; they are checked exactly like a compose service's environment.

**`--compose FILE --service NAME [--port N]`** starts one service of a compose file in the repository.

- `--port` may be left out only when the service declares exactly one distinct container port across `ports` and
  `expose`.
- `--image`, `--argv` and `--env` are refused: the compose file names the images, the command and the environment.

**Readiness:**

- an HTTP path probed with `GET`, default `/`;
- one probe every 2 s, each with a 5 s timeout (constants, stored with the declaration);
- the start timeout defaults to 120 s and is at most 600 s.

**Caps:** the context cap is 4 CPUs and 4096 MB by default (constants, stored with the declaration).
`divide_caps(context_cpus, context_memory_mb, n_containers)` gives each container an equal share, never more than 2
CPUs and 2048 MB, with the sum never above the cap: the share is rounded down, and each container needs at least 0.1
CPU and 64 MB, else the context cannot fit and the call refuses. The arithmetic is integer arithmetic in milli-CPUs
and MB, so `divide_caps(0.3, 1024, 3)` gives 0.1 CPU each; a non-finite or non-positive cap is refused. Part B uses
it.

**Credentials are refused, never rewritten.** A name whose upper-case form is `PASSWORD`, `PASSWD`, `SECRET`, `TOKEN`,
`API_KEY`, `APIKEY`, `PRIVATE_KEY`, `CREDENTIAL` or `CREDENTIALS`, that holds `PASSWORD`, `PASSWD` or `SECRET`
anywhere (`PGPASSWORD`), that ends with `PWD` or `PASS` (`MYSQL_PWD`, `REDIS_PASS`), or that ends with `_PASSWORD`,
`_PASSWD`, `_SECRET`, `_TOKEN`, `_KEY`, `_APIKEY`, `_CREDENTIALS` or `_CREDENTIAL`, refuses the declaration. A value
or an argv token that looks like a credential refuses it too: a credential-bearing flag, a `key=value` pair, a URL
with userinfo, a header, an `@file` reference to a credentials file, or anything the program's redaction would
rewrite. A `CMD-SHELL` healthcheck test is split with `shlex.split(posix=True)` first, so a flag inside the shell
string is seen. A refusal names the field and the reason, **never the token or the value**: the token is the secret.
The rules live in `runtime_signals.sources.credential_reason` and `runtime_context.credential_name_reason`, so the
runtime signals and the runtime context apply the same ones.

**The consent.** `context set` checks the terminal and the advisor role *before* it resolves an image or reads
anything, then builds the declaration, prints the plan, and asks for the typed confirmation `context set <key>`. The
plan shows every image with its local image ID, the argv or each started service (command, entrypoint, working
directory, environment, volumes, `depends_on`, healthcheck), the port, the readiness settings, the environment, the
caps, and this sentence:

> The repository's code will run inside the container sandbox: an internal network with no internet or host access, no
> published port.

**The pin.** The declaration stores the SHA-256 of the compose file and the local image ID (`sha256:...`) of every
image. Containers are started by those IDs, never by a mutable tag. `resolve_image_id` runs
`docker image inspect --format {{.Id}} -- <reference>` through `ci_check.docker_runtime()` (so `wsl.exe -e docker`
works on Windows) and **never pulls**: a missing image refuses the declaration with
`image "x" is not present locally; build or pull it yourself first, nothing is pulled`, and Docker being unreachable
refuses it too. The `--` ends the options, so a reference can never be read as a flag, and the answer must be a full
`sha256:` ID of 64 hex digits. A non-zero exit whose stderr says `No such image` or `No such object` is a missing
image; any other failure refuses the declaration with `Docker could not inspect the image: <first stderr line>`
(redacted, at most 200 characters), so a daemon outage is never reported as a missing image. Building or pulling stays
the owner's own step, outside the audit.

## The YAML subset

The project has no dependencies (`pyproject.toml` `dependencies = []`), so there is no YAML library.
`runtime_context.yaml_subset` is a small, strict parser for the subset compose files use. It never evaluates anything.

**Input:** bytes, at most 64 KB (`MAX_COMPOSE_BYTES = 65536`), UTF-8 with an optional leading BOM. A tab in
indentation, NUL and the other control characters are refused: newline and tab in content are the only ones allowed,
a carriage return only as the first half of a CRLF line ending, and DEL, the C1 controls, the Unicode line and
paragraph separators (U+2028, U+2029) and the bidi controls (U+202A-U+202E, U+2066-U+2069) are refused anywhere. A
`\uXXXX` escape is checked after it is decoded, so `"\u0000"` and `"\u001b[2J"` are refused too.

**One document.** A leading `---` line is allowed once; a second `---`, `...` and `%` directives are refused.

**Comments:** `#` at the start of a line or after whitespace, outside quotes.

**What it reads:**

- block mappings (`key: value`, plain or quoted keys, duplicate keys refused) and block sequences (`- item`, including
  `- key: value` mapping items and nested sequences), nested by indentation;
- scalars: plain, single-quoted (`''` escape), double-quoted (`\\`, `\"`, `\n`, `\t`, `\uXXXX`), and literal `|` /
  folded `>` blocks with optional `-`/`+` chomping;
- YAML 1.2 core types for plain scalars: `null`/`~`/empty is `None`, `true`/`false` are booleans, decimal integers and
  floats are numbers, and everything else is a string. A quoted scalar is always a string;
- flow collections of scalars: a flow sequence (`["python", "app.py"]`, `[80, 443]`), an empty flow mapping `{}` and a
  flat flow mapping of scalars (`{a: 1, b: "x"}`). A quoted key may hold `: ` (`{"a: b": 1}`), and every scalar
  inside a flow collection goes through the same refusals as a block scalar.

**What it refuses, with the construct and the 1-based line:**

- anchors (`&`), aliases (`*`), tags (`!`), merge keys (`<<`) and complex keys (`? `). ADR 0017 says anchors are
  bounded; refusing them is the bound, and this reader refuses them outright, inside a flow collection too;
- a second document, a document end marker and a `%` directive;
- a tab in indentation, NUL and the other control characters, the line separators and the bidi controls;
- a plain scalar that continues on the next line: it is ambiguous, so it is refused rather than guessed;
- a mapping value that is another mapping or a sequence entry on the same line (`a: b: c`, `a: - 1`);
- a nested flow collection, a block scalar's indentation indicator, an unknown escape, and anything else outside the
  subset.

**Bounds:** nesting is at most 32 levels (`MAX_DEPTH`) and the document holds at most 10,000 nodes (`MAX_NODES`).
Every item of a flow sequence and every entry of a flow mapping counts toward the node cap, so a flow list cannot
hold more nodes than a block sequence of the same size.

## The compose file is an allowlist

The program parses the compose file itself and never hands it to `docker compose`.

**Top level:** only `services` and `volumes`. A top-level `version` and `name` key is **accepted and ignored**: compose
itself ignores `version` since the Compose Specification, and `name` only names the project, which the program never
uses because every container, network and volume gets a run-scoped name and the context labels. A top-level volume
entry must be empty (`None` or `{}`); `driver`, `driver_opts`, `external`, `name` and any other key are refused,
because every named volume is created fresh for the run.

**Service keys:** only `image`, `command`, `entrypoint`, `working_dir`, `environment`, `depends_on`, `healthcheck`,
`expose`, `ports` and `volumes`. Every other key refuses the declaration and names the key and its service
(`service "web": key "build" is not allowed`), including `build`, `user`, `privileged`, `cap_add`, `devices`,
`security_opt`, `network_mode`, `pid`, `ipc`, `uts`, `cgroup`, `cgroup_parent`, `userns_mode`, `sysctls`,
`volumes_from`, `include`, `extends`, `env_file`, `secrets` and `configs`. The keys of **every** service in the file
are validated, not only the started ones, so a service outside the started set with `build` still refuses the file.

**`image`** is required for every service in the started set. A service name and a volume name match
`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,62}$`, and an image reference matches `^[A-Za-z0-9][A-Za-z0-9._/:@+-]{0,254}$`: none of
them starts with `-` or holds whitespace, a newline or a control character. A single-line field (`image`,
`working_dir`, a port string) holds no newline or tab either, so it cannot spoof a line of the consent.

**`command`/`entrypoint`:** a string (split with `shlex.split(posix=True)`) or a list of scalars, as a list of strings.

**`environment`:** a mapping (values stringified: booleans lower-case, `None` refused) or a list of `KEY=VALUE`
strings. A valueless entry (`- KEY` or `KEY:` with no value) is refused, because it would pass a host variable
through, and a duplicate key in either form is refused. Names match `^[A-Za-z_][A-Za-z0-9_]*$`; values hold no NUL
or newline and are at most 4096 characters; at most 50 entries.

**`depends_on`:** a list of service names, or a mapping whose values contain only `condition` (one of
`service_started`, `service_healthy`, `service_completed_successfully`). An unknown service and a cycle are refused.
The started set is the declared service plus its transitive dependencies, in dependency order (dependencies first),
and it holds at most 5 services (`MAX_SERVICES`).

**`healthcheck`:** only `test` (a string or a list), `interval`, `timeout`, `retries` and `start_period`. Durations are
written as compose writes them (`10s`, `1m30s`, `500ms`) and parsed to seconds; anything else is refused.

**`ports`:** read only for the container port, never published. The short form is `"80"`, `"8080:80"` or
`"127.0.0.1:8080:80"`, with an optional `/tcp`; the long form is a mapping with `target` (and an optional `protocol`,
which must be `tcp`). A port range is refused. **`expose`** is a list of ports. When no port is given, the declared
service must declare exactly one distinct container port across `ports` and `expose`, else the declaration is refused
with the reason.

**`volumes` (service):** only named volumes declared at the top level, in the short form `name:/path` or
`name:/path:ro`, or the long form `{type: volume, source, target, read_only}`. A bind mount is refused: a source that
is a path (it starts with `.`, `/` or `~`, it starts with a drive letter, or it contains a slash or a backslash), or
`type: bind`. So are an anonymous volume (`/path` alone), the Docker socket, `tmpfs` and `npipe`.

**`working_dir`:** an absolute POSIX path.

**Interpolation:** any `$` in any string scalar (a key or a value) refuses the declaration
(`"${VAR}" interpolation is not supported`), except the escape `$$`, which becomes a literal `$`. No `.env` file is
read, ever, and there are no override files.

**Reading the file safely.** `load_compose(repo_root, rel_path, ...)` reads the file and returns the plan plus the
SHA-256 of the exact bytes. `rel_path` is relative to the registered repository, every path component must stay inside
`repo_root` after resolution, no component may be a symlink or a junction (each one is checked with `os.lstat`; a
junction is seen through `os.path.isjunction` where it exists and through the `FILE_ATTRIBUTE_REPARSE_POINT`
attribute on Python 3.11), the file must be a regular file and at most 64 KB.

## The pins and staleness

`runtime_contexts` holds one row per project: the mode, the canonical specification, the compose path and its SHA-256,
the pinned image IDs, who approved the declaration and when. The row is **kept while the project exists**: no
`[retention]` limit prunes it, and `ON DELETE CASCADE` takes it with its project.

`context_document` is the single builder of the document the CLI, the MCP read tool and the HTTP API return. Per
project it carries the stored declaration, the pins, who approved it and when, and `state`:

| State | Meaning |
|---|---|
| `none` | the project declared no runtime context |
| `ready` | the declaration is stored and its pins still hold |
| `stale` | a pin no longer holds, with the reasons |

The stale reason text is exactly `context approval stale; run agimaestro context set --project <key>` plus the
specific cause.

In this part staleness checks only the compose file: a missing file, a file that is now a link, or a SHA-256 that
differs from the pin. Image-ID staleness needs Docker, so the document says `images_checked: false`; part B checks the
images at start. `check_pins(context, repo_root=..., inspect=...)` does both and is what part B uses;
`context show --check-images` adds the image check to the document.

The pins **fail closed**: a stored context with no compose SHA-256 in compose mode, with no image IDs (or an
`image_ids` that is not a mapping), or with an image the stored IDs do not cover is `stale` with a reason, never
`ready`. A `DeclarationError` while checking the images is one more reason, never a replacement for the ones already
collected.

## The sandbox

`runtime_context.sandbox.Sandbox` starts the declared application, probes it, collects its logs and tears everything
down. Every Docker call goes through one injectable runner, `DockerRunner = Callable[[list[str], float], ...]`: the
arguments after the `docker` command and a timeout in seconds, defaulting to `ci_check.docker_runtime()`'s command with
`subprocess.run(..., capture_output=True, text=True, encoding="utf-8", errors="replace", timeout=...)`. It is never a
shell, and every host path goes through `runtime.path(...)`, so `wsl.exe -e docker` works on Windows.

**The order of a start:**

1. **The pins.** `store.check_pins(context, repo_root=..., inspect=...)` with the real `docker image inspect` through
   the runner. A stale declaration is a `SandboxUnavailable` carrying part A's stale text, before any container runs. A
   compose context re-parses the compose file of the **exported snapshot**, never the live repository, and its SHA-256
   must equal the pin.
2. **The identity.** `context_id = uuid4().hex[:12]`, and every container, network and volume carries
   `agimaestro.context=<id>`, `agimaestro.run_id=<run_id or "">`, the owner (`agimaestro.job_id=<id>`, or
   `agimaestro.pid=<pid>` and `agimaestro.process_start=<start>`) and `agimaestro.project=<key>`.
3. **The snapshot.** `runtime_context.snapshot.export_snapshot(repo_path, commit, dest)` runs
   `git -C <repo> archive --format=tar <commit>` (the commit validated as a 40 or 64 hex id), writes the stream to a
   temporary file under the context directory and extracts it into an empty `dest` with `filter="data"` where the
   interpreter has it. The export is never held in memory, it is refused as soon as it passes 512 MB, and the whole
   read is bounded by `GIT_TIMEOUT_SECONDS` (300 s): a `git archive` that hangs is killed and reaped, and the
   destination this call created is removed. A member that is a link, a device, an absolute path or a path that
   escapes `dest` is skipped and listed. The result is then sanitized with
   `executor.sanitize_and_verify_worktree_isolation`: links, secret files and database files are removed. The live
   working tree is never read. `dest` is `<home>/runtime-contexts/<context_id>/snapshot`
   (`paths.runtime_contexts_dir`).
4. **The network.** `docker network create --internal -o com.docker.network.bridge.gateway_mode_ipv4=isolated -o
   com.docker.network.bridge.gateway_mode_ipv6=isolated --label ... agimaestro-ctx-<id>` (see "The network" below).
5. **The volumes.** `docker volume create --label ... agimaestro-ctx-<id>-<volume>` for each declared volume the
   started set mounts.
6. **The caps.** `divide_caps(context cpus, memory_mb, n)` with `n` = the started containers + 1 (the probe) +
   `extra_containers`, the slots for the browser and the benchmark runner.
7. **The services**, in dependency order. Each one is started with `run -d --pull never --name
   agimaestro-ctx-<id>-<service> --network agimaestro-ctx-<id> --network-alias <service> --cap-drop=ALL
   --security-opt=no-new-privileges:true --read-only --tmpfs /tmp:rw,nosuid,nodev,size=64m,mode=1777 --tmpfs
   /run:rw,nosuid,nodev,size=16m,mode=1777 -e HOME=/tmp --pids-limit 512 --log-opt max-size=10m --log-opt max-file=2
   --cpus <c> --memory <m>m --memory-swap <m>m` and the labels. `--user` is the image's configured user
   (`docker image inspect --format {{.Config.User}} -- <id>`) when it is set and not `root`/`0`/`0:0`, else `1000:1000`.
   The declared environment is `-e K=V`, a named volume is `--mount type=volume,src=agimaestro-ctx-<id>-<name>,dst=<target>[,readonly]`,
   the healthcheck is `--health-cmd` (a `CMD-SHELL` string as it is, a `CMD` list `shlex.join`ed) with
   `--health-interval`, `--health-timeout`, `--health-retries` and `--health-start-period`, and the entrypoint is
   `--entrypoint <first>` with the rest prepended to the arguments. The image is always its pinned `sha256:` ID, never
   a tag. The snapshot is mounted read-only, and only into the declared service (image mode: `app`):
   `--mount type=bind,src=<snapshot>,dst=<working_dir or /work>,readonly` and `-w` that path. No `-p`/`--publish` is
   ever passed, no Docker socket and no other host path is mounted. Before a service starts, its `depends_on`
   conditions are waited for within the start timeout: `service_started` (`State.Running`), `service_healthy`
   (`{{.State.Health.Status}}` == `healthy`) and `service_completed_successfully` (exited, code 0).
8. **Readiness.** The pinned `http-probe` image (`curlimages/curl`, `--pull never`) runs on the same network with the
   same hardening and labels: `curl -sS -o /dev/null -w %{http_code} --max-time 5 --proto =http
   http://<declared service>:<port><ready path>`. There is no `-L`: redirects are never followed, and only a 2xx answer
   is ready. One probe every 2 s until the start timeout. A declared container that exits during the wait ends the wait
   at once with its exit code in the reason. A missing probe image is
   `the http-probe image is not present; run agimaestro tools pull --tool http-probe`.

**The reasons.** `SandboxUnavailable.reason` is what a check puts in the report's scope: Docker unreachable, a
Docker older than 28.0 that cannot isolate the network, an image missing, a stale declaration, the application crashed
(with its exit code), it never became ready (with the last probe status), or the probe image is missing.

**The logs.** `Sandbox.logs()` runs `docker logs --timestamps --tail 20000 <container>` for each started container,
bounded to 4 MB per container, and feeds the lines to `runtime_signals.pipeline.process_log_lines(repo_path=<snapshot>)`
in memory. Nothing raw is ever written to disk. The scrubbed signatures go to `sandbox_log_signatures`, keyed by
`(run_id, signature_hash)`, through `store_sandbox_signatures`; they never enter `runtime_signatures`, so
`runtime_seen`, the audit's focus, the after-deploy watches and the model exposure never read them. `context check`
stores none: it prints the templates.

**Teardown.** Bounded (60 s in all) and idempotent: `rm -f` every container with the context label, `network rm`,
`volume rm -f` every volume with the label — all found by `--filter label=agimaestro.context=<id>`, never by name
alone — then the snapshot directory is deleted. A failure is collected in the result and never raised, `__exit__`
always tears down, and a resource labelled `agimaestro.keep=true` (a holder container) is never touched.

**Orphans.** `runtime_context.reaper.reap_orphans(db_path, *, runner, is_alive)` lists the containers, networks and
volumes with the `agimaestro.context` label, groups them by context id, and removes a context's resources only when its
owner is gone: an Engine job that is not `RUNNING` (or no such job), or a foreground process that
`engine.runner._process_alive` says is not alive. Missing or unreadable owner labels leave the context alone and are
reported. It also removes a `<home>/runtime-contexts/<id>` directory whose context left no resource behind and that has
not been touched for the teardown bound — unless the `owner.json` file the start wrote there before its export names a
process that is still alive, which is how a slow export is never swept out from under its own start. Docker being
unreachable answers `{"skipped": "docker unreachable"}`. The
Engine calls it from its start-up and periodic recovery (`RUNTIME_CONTEXT_REAP_FAILED`, `RUNTIME_CONTEXT_REAPED`), and
the maintenance retention run reports it as its `runtime_contexts` line.

### The network

`docker network create --internal -o com.docker.network.bridge.gateway_mode_ipv4=isolated -o
com.docker.network.bridge.gateway_mode_ipv6=isolated --label ... agimaestro-ctx-<id>`.

`--internal` alone is not enough. It takes the network's default route away, but Docker still puts the network's
gateway address on the host's bridge, and a host service listening on every address (`0.0.0.0`, `::`) answers a
container there: found live, a WSL host's port 80 was reachable from an `--internal` network. Gateway mode `isolated`
gives the host no address in the network at all, for IPv4 and IPv6, so nothing on the host is reachable from a
container.

Docker refuses `isolated` without `--internal`, and an older Docker could ignore the option instead of refusing it, so
the start requires **Docker 28.0 or newer**. `docker_isolates_networks(server_version)` reads the major version of the
server, and a start on anything older — or on a version that cannot be read — is a `SandboxUnavailable` before any
container, network or volume is created: `Docker <version> cannot isolate the sandbox's network from the host; Docker
28.0 or newer is needed`.

### WSL and the empty argument

`wsl.exe -e` refuses an empty argument (`E_INVALIDARG`, found live), and a compose command often has one
(`redis-server --save ""`). When the runtime's command is `wsl.exe ... docker` and any argument is empty, the call goes
through `bash -c` with `WSL_ARGV_FROM_STDIN`: the arguments are written NUL-separated to the process's stdin and
`exec docker "${args[@]}"` runs Docker with them. No shell parses an argument, the exit code is Docker's own, and the
call is never split in two. An argument that holds a NUL character cannot be passed that way and is refused. Every
other call stays on argv.

## The surfaces

`agimaestro context --project <key>` keeps printing the project's metadata (the `agimaestro_get_context`
document); `set`, `show` and `remove` are the runtime context's subcommands.

| Surface | What it does |
|---|---|
| `agimaestro context set --project K [--compose FILE --service NAME] [--image IMG] [--port N] [--ready-path P] [--start-timeout S] [--env KEY=VALUE]... [--argv TOKENS...]` | Human-only: an interactive terminal, the plan, the typed confirmation `context set <key>`, then the stored document. `--argv` takes the rest of the command line and must be last. |
| `agimaestro context show [--project K] [--json] [--check-images]` | Read-only: the document, or one project's block. `--check-images` asks Docker for each image's ID. |
| `agimaestro context remove --project K` | Human-only: the typed confirmation `context remove <key>`. |
| `agimaestro context check --project K [--json]` | Human-only: the plan, the typed confirmation `context check <key>`, then the sandboxed start of the project's `HEAD` commit, readiness, the log templates, teardown, and `{"project", "commit", "context_id", "ready", "reason", "seconds_to_ready", "log_templates", "teardown"}`. |
| MCP `agimaestro_runtime_context` (optional `project_key`) | Read-only, built from `context_document`. |
| `GET /api/v1/context[?project=<key>]` | Read-only, the same document. |

`context set`, `context remove` and `context check` are never MCP tools and never have an HTTP route: a request to them
is a `404`, not a refused one. They refuse without an interactive terminal and under `AGI_MAESTRO_ROLE=advisor` (exit
**3**), before any image is inspected, any file is read or any container is started.

## `UI-RUNTIME`

`UI-RUNTIME` runs in `pre-release` (and in any profile with `--checks +UI-RUNTIME`): the audit starts the project's
application in the sandbox, crawls it and drives its declared flows in the browser container, and the hits become E1
findings at finalization. A project with no runtime context, or one whose browser image or asset is missing, skips the
check with the reason in the report's scope; an error never fails the audit.

### The browser image and its assets

`tools.json` pins the official Playwright image by version and by the digest of its multi-architecture manifest list
(`mcr.microsoft.com/playwright/python:v1.65.3-noble@sha256:480ed466...`, read from the registry on 2026-12-10), with
`serves: []` like `http-probe`, `optional: true`, `container_only: true`, `approx_size_mb: 1050` and the official page
as its `source_url`. A plain `agimaestro tools pull` skips it; `agimaestro tools pull --tool playwright` downloads it.

The entry's `assets` extend the asset schema with four optional fields, validated fail-closed:

| Field | Meaning |
|---|---|
| `kind` | `file` (a tarball holding one member) or `wheel` (a Python wheel for one Docker server architecture) |
| `member` | A `file` asset's member inside the tarball: a relative path, no `..`, no backslash, no control character |
| `member_sha256` | That member's own SHA-256, checked after the tarball's |
| `platform` | A `wheel`'s platform: `linux/amd64` or `linux/arm64`, the Docker server's own architecture |

A `file` asset must give `member` and `member_sha256` and must not give `platform`; a `wheel` must give `platform` and
must not give `member` or `member_sha256`. An unknown kind or platform, a missing field the kind needs, a field the
kind does not use, a digest that is not 64 hex digits or a URL that is not `https://` refuses the whole `tools.json`.

The pinned assets are:

- **axe-core 4.14.1**, a `file` asset: the npm tarball, its SHA-256, and the member `package/axe.min.js` with its own
  SHA-256;
- **the Python library**, which the official image does **not** ship (verified live: the image has Python 3.12 and the
  browsers, no `playwright` package; 1.65.3's only dependency is `greenlet`), as wheels per platform: `playwright`
  1.65.3 and `greenlet` 3.5.6, each for `linux/amd64` and `linux/arm64`.

The platform is the Docker server's: `docker version --format {{.Server.Arch}}` answers `amd64` or `arm64`, and
anything else makes the check unavailable with the reason.

### What the live run against the real image changed

A live run against the pinned image and a disposable fixture application (a 500 page, a console error, an uncaught
page error, critical accessibility violations, a flow that meets a 404) found four things the fakes could not:

- **The wheel's size.** The Playwright wheel is 54 MB, so a fixed 16 MB download bound refused it. Every asset now pins
  its exact size (`size` in `tools.json`): the download must be exactly that long, which is also the read's bound.
- **The target name.** The image-mode service is named `app`, and `.app` is a top-level domain on Chromium's HSTS
  preload list, so the browser upgraded `http://app:8080` to HTTPS and failed. The declared service also answers to
  `agimaestro-target` on the sandbox's network (a name with a hyphen is never a top-level domain), and the browser always
  reaches the application by that name; a compose service named `dev` or `page` would have failed the same way.
- **Chromium's own network messages.** Every broken link logged `Failed to load resource: ... 404` as a console error,
  a 4xx in disguise. Those messages are never console errors: a 5xx is its own hit and the crawl never reports a 4xx.
- **Error pages.** axe judged the server's default 404 and 500 pages (`document-title`, `html-has-lang`) on every broken
  link. Accessibility is judged only on pages that answered 2xx (or whose status is unknown), in the crawl and in flows.

A second live run, for the verified file pointer and the recheck, found two more:

- **Docker's log stamps.** `docker logs --timestamps` puts a stamp before every line, and with it a traceback's indented
  frame lines were no longer frame lines: one traceback became several records and no frame was mapped. The sandbox
  now takes the stamp off every line and mines the lines in groups of one second with that second as their time, so a
  traceback is one signature, mapped to its file and line, at the application's own time. The 500 of the fixture's
  `/boom` then carried the verified pointer `app.py:6`, the line that raised.
- **Where a 5xx belongs.** The 500 of `/boom` arrived while the browser was still on `/`, so the finding listed `/`, and
  a recheck of `/` alone passed a real fix and a "fix" that deleted the page alike. A 5xx recheck always visits the
  failing route itself: the real fix passed, and the deleted page was refused (`the page '/boom' no longer answers`).

### The download, and how the wheels reach the browser

`agimaestro tools pull --tool playwright` is human-only, and nothing is downloaded before the typed confirmation. The
consent states the image's size and every asset (name, version, platform and source host); an asset that is missing or
does not match its pin is downloaded only after that consent too, even when every image is already present. Then:

1. the image is pulled by its digest reference;
2. the axe-core tarball is downloaded over HTTPS from the exact URL, capped at 16 MB, its SHA-256 checked, the member
   read with `tarfile` (it must be a regular file; nothing else is extracted to disk), the member's SHA-256 checked, and
   the file written to `<home>/cache/assets/axe-core-4.14.1/axe.min.js` (`paths.assets_dir`, exempt from retention). A
   mismatch deletes what was written and fails with both digests;
3. the platform's wheels are downloaded the same way, into `<home>/cache/assets/<name>-<version>/`;
4. the wheels are extracted into a host staging directory (zip members only: no absolute path, no `..`, only regular
   files and directories; only the executable bit is kept), the named volume
   `agimaestro-asset-playwright-py-1.65.3` is created with the labels `agimaestro.keep=true` and
   `agimaestro.asset=playwright-py`, and one helper run of the pinned image populates it:

   ```
   run --rm --pull never --network none --cap-drop=ALL --security-opt=no-new-privileges:true --read-only --user 0
       -v <staging>:/src:ro -v <volume>:/dst --entrypoint sh <image>
       -c 'cp -R /src/. /dst/ && chmod -R a+rX /dst && chmod 755 /dst/playwright/driver/node'
   ```

   The script is a constant: no repository input reaches it;
5. a manifest of every file's SHA-256, computed from the verified wheels' members, is written to
   `<home>/cache/assets/playwright-1.65.3/site-manifest.json`;
6. the holder container `agimaestro-keep-playwright` is created from the pinned image with the volume mounted
   read-only (`--mount type=volume,src=<site volume>,dst=/agimaestro-site,readonly`), so a prune removes neither the
   image nor the volume. A holder of that name that mounts another volume, or none, or that was created from another
   image, is removed with `docker rm` and created again;
7. the older site volumes of the same `agimaestro.asset=playwright-py` label are removed with `docker volume rm`, and
   the pull reports what it removed. A volume a container still uses is reported as kept, never forced: the holder
   mounts the new volume by then, so the older ones are free.

**Why a volume and not a bind mount.** A wheel extracted on a Windows disk loses its executable bit, and Docker's
`--tmpfs` is `noexec`, so the Playwright Node.js driver cannot run from either. `/tmp` must stay `noexec` (never add
`exec`). The volume is populated by a container, so its files keep the mode the populate script gives them.

**Before every run** a short read-only run of the same image hashes the volume's files (a fixed stdlib Python snippet
passed by argv, `--network none`, every capability dropped, the volume read-only) and compares them with the manifest.
A missing volume, a missing manifest and a mismatch all make the check unavailable with the reason, before the browser
container is started.

`maintenance.tools_check` reports the browser image, or one of its assets, as missing only when an enabled project has a
runtime context. The rule is the context, not the profile: a profile is a one-off choice, and a context is the owner's
standing consent to start the application.

### The runner

`runtime_context/ui_runner.py` runs **inside** the browser container. It is self-contained (the standard library plus
the `playwright` package from `/agimaestro-site`) and never imports `agi_maestro`. It is mounted read-only at
`/agimaestro/ui_runner.py` and invoked as `python /agimaestro/ui_runner.py '<job json>'`: the job is one argv JSON
string, the last argument. Stdin is read only when no argument is given, because `docker_argv` already uses stdin for
the WSL empty-argument trick and the two must never compete for it.

The job is `base_url` (`http://<service>:<port>`), `start_path`, the crawl bounds (depth 2, 30 pages, 5 query variants
per path, 15 s per page, 2 s of network quiet after load), the flows from `[[ui_flows]]` (name, start, steps, timeout),
the axe path `/agimaestro/axe.min.js`, and whether screenshots are wanted. An optional `pages` list replaces the crawl:
the run visits exactly those relative paths, in order, and follows no link (its depth is 0). The recheck of a fix uses
it to run only the pages its finding listed. An optional `crawl` (default true) turns the crawl off entirely: `false`
visits no page at all unless the job names its `pages`, and runs only the flows, which is what a recheck of a
flows-only finding needs (an empty page list is "no page", never "crawl").

It:

- launches Chromium headless with `--no-sandbox` (the container is the sandbox) and never `--disable-dev-shm-usage`
  (the container gets a bounded `/dev/shm`);
- refuses any request whose origin is not `base_url`'s: route interception aborts cross-origin requests, so nothing
  leaves even if the network allowed it;
- crawls same-origin links, normalizing each URL (the fragment is dropped, and at most five distinct query variants of
  a path are kept), and records per page the responses from the app origin with status >= 500 (the normalized route
  and the status), the uncaught page errors, the console messages of type `error`, and the axe-core violations of
  impact `critical` or `serious` with the rule id and each node's target selector;
- stamps every hit with `at`, the container's clock in UTC epoch milliseconds (`time.time()`), which is what the check
  correlates with the application's log frames;
- runs each declared flow: `goto` a relative path, `click`/`fill`/`press` a selector, `expect_status` checks the last
  navigation's status. A step that fails ends that flow with a `flow_failed` hit naming the step index and kind, never
  the page text; the same collectors run during the flows, and the flow's own timeout bounds it;
- never reports a 4xx from the crawl;
- prints ONE JSON document on stdout: `{"pages": [...], "page_statuses": {"/checkout": 200}, "hits": [{"kind",
  "where", "at", "route", "status", "rule", "impact", "selector", "message"}], "screenshots": [...], "truncated":
  bool}`, at most 2000 hits, each message bounded to 2 KB, and at most 50 screenshots of 512 KB each. `page_statuses`
  is each visited page's own status, `null` for a page that could not be loaded: the recheck reads it to tell a page
  that still answers from one that is gone.

### The check

`runtime_context.ui_check.run_ui_check(db, *, project_key, context, repo_path, commit, owner, home, run_id, ...)`
needs the browser image (by digest, `--pull never`) and the verified axe asset and wheels; anything missing is
`UNAVAILABLE` with the reason and the `tools pull --tool playwright` command. It then starts a `Sandbox` for the commit
with `extra_containers=1`, and runs the browser container on the sandbox's network with the sandbox's hardening:

```
run --rm --pull never --network <net> --cap-drop=ALL --security-opt=no-new-privileges:true --read-only
    --tmpfs /tmp:rw,nosuid,nodev,size=512m,mode=1777 -e HOME=/tmp -e PYTHONPATH=/agimaestro-site --shm-size=256m
    --pids-limit 512 --memory <m>m --cpus <c> --user pwuser
    --mount type=volume,src=<site volume>,dst=/agimaestro-site,readonly
    -v <runner dir>:/agimaestro:ro --entrypoint python <image> /agimaestro/ui_runner.py <job json>
```

Docker's DEFAULT seccomp profile applies: never `--privileged` and never `seccomp=unconfined`. The caps are the
sandbox's divided share for the reserved slot. The site volume and the `/agimaestro` directory are two separate
read-only mounts, because a mount nested inside a read-only mount fails (verified live). The per-run `/agimaestro`
directory lives under the context's own directory (`<home>/runtime-contexts/<context_id>/agimaestro`) and holds only
the runner and the re-verified `axe.min.js`; the sandbox's teardown removes it with the snapshot.

The runner's stdout is read through the bounded reader (`benchmarks.runner.bounded_run`), 4 MB. The application's logs
are collected with `sandbox.logs()` into `sandbox_log_signatures` for the run, and everything is torn down in a
`finally`; the document always carries the `teardown` result, `null` when no sandbox was started.

The run's `program_check_runs` row keeps the whole document; the `AUDIT_UI_RUNTIME_RUN` event carries only its
summary: the counts per kind, the pages visited, the flows run, the status and the reason, never a hit's message.

**Nothing raw is written to disk.** Each hit's `message` is scrubbed with `runtime_signals.pipeline.scrub_text` and
mined with `mine_template` in memory as soon as the document is parsed, and only the template is kept.

### The verified file pointers

A UI finding may get a file location from the application's own log frames, and only a verified one counts
(ADR 0017 §2).

- **The correlation.** After the browser run, `ui_check.correlate_hits` looks at each `http_5xx` and `page_error` hit
  and at the run's `sandbox_log_signatures`: a signature of level `ERROR` or `CRITICAL` with a `mapped_location` whose
  `[first_seen_at, last_seen_at]` window (UTC, second resolution) overlaps `[at - 2 s, at + 2 s]`. Several candidates:
  the one closest in time; two different locations at the same distance are a tie, and a tie is no pointer at all.
- **The verification.** `ui_check.verify_location` keeps a location only when it is a relative path inside the
  snapshot, a regular file at the audited commit (a link is never a pointer's target), not a secret or database file
  (`executor.is_forbidden_secret_or_db_file`), and a line within the file's line count. The file is read from the
  commit itself (`git show <commit>:<path>`), which is exactly what the snapshot exported.
- **What it changes.** Only then the hit carries `file_path`, `line` and `location_source = "sandbox_log_frame"`.
  Console errors, accessibility violations and flow hits never get a pointer: there is no reliable correlation for
  them.

### The findings

`runtime_context/ui_findings.py` turns the run's document into canonical E1 findings at finalization, one per
`(check_id, signature, selector)`:

| Kind | Signature | Selector | Severity |
|---|---|---|---|
| `http_5xx` | the status code with its normalized route | — | HIGH |
| `page_error` | the scrubbed template | — | HIGH |
| `console_error` | the scrubbed template | — | MEDIUM |
| `a11y` | the axe rule id | the node's target | HIGH for `critical`, MEDIUM for `serious` |
| `flow_status` | the status code | `flow:<name>:<step index>` | MEDIUM |
| `flow_failed` | the scrubbed template | `flow:<name>:<step index>` | MEDIUM |

The finding's prose holds only the check, the page paths and flows (sorted, deduplicated, at most 20 listed), the
selector and the rule or status: no page text and no console text. The scrubbed template is the signature, and it
lives in `findings.ui_evidence_json` with the kind, the rule or status, the pages and flows, the screenshot's path, the
verified pointer and its source, and the fingerprint.

**A verified pointer makes the finding a located one.** A finding whose hit carries a verified location stores
`file_path` and `line_start`/`line_end` (the line), says in its evidence that the pointer came from the application's
log at the time of the failure, and is `execution_eligible = 1`: the repair loop may fix it, its scope is that file
plus tests, and `apply_policy` judges it like any other finding. A finding without one stays file-less and
`execution_eligible = 0`: SARIF exports it with `properties.scope = "repository"`, `apply_policy` never auto-approves it
whatever the policy (the rule requires the verified `location_source` and a file and a line, the same predicate the
finding's own upsert uses, so a row that cites a file without a verified source is still no verified location), and
the repair loop cannot fix it, because its scope would be empty. The fingerprint is `(check, signature, selector)`, so
a pointer that appears or disappears updates the same finding.

The same fingerprint seen again updates the finding; a later full run in which the hit is gone resolves it as gone; a
diff-scope run never resolves one; and a check that was unavailable resolves nothing, because it saw nothing. A run
that saw only part of the application resolves nothing either: one whose hit cap dropped hits, or one that stopped at
its page cap, which may resolve only a finding whose evidence pages it all visited.

### The recheck

`runtime_context/ui_recheck.py` is the fix acceptance of a `UI-RUNTIME` finding (ADR 0017 §2): the browser runs again,
never the diff. `ui_recheck(worktree, finding, *, db_path, home, ...)` answers `status` (`passed`, `UI_STILL_FAILS`,
`UI_NEW_HIT` or `UI_UNVERIFIED`), `reason` and `feedback`.

- **The scope** is the finding's own evidence: the pages it listed, and the flows it listed by name from the project's
  current declarations. The crawl is always off (`crawl = False`), so a finding that lists only flows runs only those
  flows and visits no page: an empty page list is "no page", never "crawl". A page that is no longer a relative path, a
  flow the project no longer declares, a page the run could not visit, and a page that no longer answers (a 404, a 410,
  or a page that cannot be loaded) are `UI_UNVERIFIED` with the reason; a fix that removes the page is not a verified
  fix.
- **The commit** is a commit object, never a ref: `benchmarks.recheck.capture_worktree_commit` is the same capture the
  benchmark recheck uses, so the worktree's branch, `HEAD` and `git status` are untouched.
- **The run** is `ui_check.run_ui_check` with `pages` (the crawl is replaced), the listed `flows` and `crawl = False`,
  in a fresh sandbox, with `store_signatures = False`: a recheck's log signatures are not evidence for an audit run, so
  nothing is written to `sandbox_log_signatures`.
- **The verdict.** The hit is gone when no new hit has the same signature and selector; a new hit of the same rule (the
  axe rule, or the kind for every other hit) is `UI_NEW_HIT`; a check that cannot run (a missing image or asset, a
  missing or stale context, a sandbox that cannot start, a runner failure) is `UI_UNVERIFIED`, never a pass.
- **Nothing raw is written.** The feedback names only templates, selectors, rules and statuses, exactly what the
  finding's own evidence already holds.

It runs where the benchmark recheck runs: the repair loop's fix acceptance step (before the diff review, so a fix the
browser still fails is rolled back with the recheck's feedback) and the executor's acceptance, on every path that can
mark a finding `VERIFIED`. The project's tests and the diff review still apply.

### Model exposure and screenshots

The scrubbed templates and the page paths may be added to a candidate's prompt only as the project's `runtime
exposure` allows (`none` by default: no model; `local`: only a loopback-verified local model; `all`), always wrapped as
untrusted data and inserted before the trusted contract. `ui_findings.prompt_with_ui_evidence` reuses
`runtime_signals.usage`'s machinery for exactly that.

Screenshots are off by default. With `[ui] keep_screenshots = true` the runner returns one per page or flow that
produced a hit, and the check writes them under `reports/<run_id>/screenshots/`; a finding names the screenshot of its
first page or flow. They are never sent to a model and never exported, and `[retention] screenshot_days` (default 30)
prunes them even when their report is kept.

## What this part does not do

`PERF-BENCH` runs in `pre-release` (and in any profile with `--checks +PERF-BENCH`): the audit measures the project in
the sandbox right after its deterministic tools, and the measurements become E1 findings at finalization
([benchmarks.md](benchmarks.md#the-audit)). The sandbox reserves its slot (`extra_containers`) and divides the caps over
it.
