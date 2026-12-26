# Matching findings

[ADR 0016](adr/0016-additions.md) §4. This page is the short version: what is compared, when two findings become one,
what the merged finding keeps, and how to undo it. The commands are in [cli.md](cli.md#embedding-based-matching).

## Why

The phase 5 gate left one follow-up: an agent finding and a tool hit on the same defect stayed two findings. The
report therefore listed a Semgrep hit as "not fixed" although the fix removed it, and the same defect could be
counted twice. Matching also keeps a finding's identity across runs when its fingerprint drifted, and it groups
similar findings for the learning of §5 ([learning.md](learning.md)).

## The text

A finding is embedded as a short text: its title, its check id and its file, then a snippet of at most 20 lines around
the finding's own lines (its own lines plus up to two lines of context on each side).

- The snippet is read from the repository and passed through `redaction.redact_text`.
- No snippet is read for `SEC-SECRETS` (its evidence is the secret) or for a path
  `is_forbidden_secret_or_db_file` refuses (`.env`, `id_rsa`, `*.pem`, `*.db`, ...).
- Never a whole file: the read stops at the last line of the window.

## The similarity

Two providers ship. The deterministic one needs no dependency, no model and no network; the local model one talks to
Ollama on loopback and is chosen only when a human says yes (see [The provider choice](#the-provider-choice)).

### The deterministic method

1. The text is normalized: lowercase, punctuation to a space, whitespace collapsed.
2. It is cut into word 3-shingles and character 5-shingles.
3. Each shingle is hashed with BLAKE2b (8 bytes) and the two sets are unioned.
4. Two texts are compared by the **Jaccard index** of their hashed shingle sets: `|A & B| / |A | B|`.

It is deterministic (BLAKE2b, never `hash()`, whose seed changes per process), symmetric, 0 for two texts with nothing
in common and 1 for two identical texts.

`MERGE_THRESHOLD` is **0.30**. It is calibrated, not guessed: the phase 5 pairs (a Semgrep E1 hit and the agent's E2
command injection on the same lines; zizmor's and the agent's workflow permission finding) share their whole snippet
and score well above it, while a labelled set of distinct findings of the same files, three to five lines apart and
with different check families, scores well below it. `tests/test_similarity.py` asserts the decisions and the margin
on both sides.

### The local model method

`OllamaEmbeddingProvider` sends the finding texts to `POST /api/embed` on `http://127.0.0.1:11434` in batches of 32
and compares two vectors by their **cosine**. A cosine is not a Jaccard index: two unrelated findings of one file
still share their file, their check family and a line of context, and an embedding model scores that well above 0.30,
so the deterministic threshold would merge them. The local provider therefore carries its own
`MERGE_THRESHOLD_LOCAL` of **0.80**, and the merge compares against the provider's `threshold`, never against one
global constant.

The calibration of 0.80 is done with a fake provider in `tests/test_local_embeddings.py`: the same-defect pairs score
0.95 and the distinct pairs 0.55, and the threshold sits between them with a 0.05 margin on both sides. The real model
is never called in a test, so that proves the decision flips at the threshold, not that 0.80 is right for every model.
The gate re-checks it on real data, and a model whose scores sit elsewhere needs its own calibration.

A batch the API refuses yields an empty vector per text and records the reason in the provider's `last_error`, so a
merge pass degrades to "no match" instead of aborting the finalization. An empty vector is never cached.

## When two findings merge

At finalization, after the tool findings were upserted:

- **the same file**, and
- **their line ranges overlap or are at most 5 lines apart**, and
- **either their check families match or their similarity is at or above the provider's threshold**
  (`MERGE_THRESHOLD` 0.30 for the deterministic method, `MERGE_THRESHOLD_LOCAL` 0.80 for the local model's cosine).

The **check family** is the check id's prefix up to its second dash: `INFRA-CI-SECURITY` and `INFRA-CI-OTHER` are both
`INFRA-CI`. An id with fewer than two dashes is its own family (`SEC-INJECTION`, `BUG-LOGIC`), which keeps two
different checks of one category apart. A one-word id is not a catalog check id, so the catalog's category is its
family when the catalog knows it and the id itself otherwise.

**Which pairs are eligible:**

- exactly one side is a tool finding (it carries `tool_evidence_json`) and the other is an agent finding;
- or both are agent findings of different runs, which is a drifted fingerprint.

Two tool hits never merge: the same tool's two hits are two places, and two tools' hits are two checks. An advisory
(E4) never merges: it is an opinion with a direction, not a defect. A finding the user decided on, or one that is
resolved, is never merged with another source, because the merge would hide that source behind the decision; a drifted
fingerprint is the same finding, so its decision carries.

**A drift needs the similarity.** A cross-source pair (a tool hit and an agent finding of the run) matches on the
check family alone. A drifted fingerprint is two agent findings of different runs, and there the family is not enough:
two different defects of one check in one file are not the same defect, so the similarity has to reach
the provider's threshold too.

**A drift onto a resolved finding reopens it.** A regression whose fingerprint drifted is not hidden: the existing
finding keeps its id and its decisions and goes back to `OPEN` with the new run's execution eligibility, the way an
exact-fingerprint regression does (`REGRESSION_REOPENED`). A dismissed or deferred finding keeps its lifecycle, because
the user decided.

**The survivor is re-read after each merge.** A finding that already holds a tool source never takes a second tool
hit, and a row that was merged away is never merged again. A merge repoints every alias and every
`merged_into_finding_id` that pointed at the merged-away row to the survivor, and flattens that row's
`merged_sources_json` into the survivor's, so no chain is left behind.

## What the merged finding keeps

- the tool's `tool_evidence_json`, so the tool recheck still runs;
- the agent's E2 source, so E3 repro-first stays possible;
- the stronger evidence class for display: E3 (a test proves it) > E2 (code evidence a second model verified) > E1 (a
  tool's raw hit) > E4 (an opinion).

The survivor is the finding with the stronger class, and on a tie the older one. The other row is archived and marked
`merged_into_finding_id`; it is left out of the run's listings and is never matched by its fingerprint again.

`merge_method` records how the merge matched: `family`, `similarity` or `fingerprint_drift`. It is on the finding, in
the review report (`- **Merged:** ...`), in the `findings` listing and in the SARIF property `merge_method`.

## Aliases

Both fingerprints become aliases of the survivor in `finding_aliases` (`alias_fingerprint` → `finding_id`). A later run
that produces either one matches the survivor instead of creating a new finding, so a drifted fingerprint keeps the
finding's id and the user's decisions.

## The repair gates read the sources, not the class

One column cannot allow both gates, so they read the sources:

- the tool recheck runs when the finding has `tool_evidence_json` (not only when `evidence_class = 'E1'`);
- E3 repro-first is possible when the finding has an agent E2 source (not only when `evidence_class = 'E2'`);
- the display class stays the stronger one.

The tool recheck and `_resolve_gone_tool_findings` read the tool's own `check_id` and fingerprint from
`tool_evidence_json`, and they count the finding's aliases as its own, because a merge may have joined two check
families and changed the row's fingerprint.

## Undo

`agimaestro findings unmerge <finding_id>` (human-only) splits a merge back into its sources. The survivor's
`merged_sources_json` is flattened, so it lists every source the merge joined, including the ones that came through a
nested merge. Each of them goes back to its own pre-merge snapshot — the state it had before it was first merged into
anything: its own evidence class, tool evidence, repro and origin, its lifecycle and execution eligibility, its
`merge_method` and `merged_sources_json` cleared, and `merged_into_finding_id` NULL. Its own fingerprint stops being an
alias of the survivor. The survivor gets its own snapshot back the same way, and every pair among the split's findings
is recorded in `finding_merge_splits`, so the next finalization never merges them again.

## The provider choice

The program asks once, with `agimaestro embeddings set`: "For your data's safety, shall a small local model do
this?" The first start (`agimaestro setup`) asks it no more: it offers no download, uses a local model that is already
installed and pulled, and otherwise keeps the present default and names `embeddings set` in one line.

- **yes** records `local`. The program then chooses the runtime and the model itself, installs Ollama when no runtime
  is present, pulls the chosen model and verifies its digest. When any of that fails, the answer is still recorded and
  matching falls back to the deterministic method with the reason.
- **no** records `deterministic`.
- **unanswered** is `deterministic` with the notice that `agimaestro embeddings set` can change it.

The answer is stored in `app_settings` under `embedding_provider` and shown in `status` (CLI, MCP and the API) as
`choice`, `answered`, `provider`, `model`, `method`, `notice`, `reason`, `set_command` and `remote`. ADR 0021 amends
ADR 0016 §4: the owner may add a remote provider of their own, and the program then holds a key for it — one owner-only
file, never shown. The program never selects `remote` itself, never suggests it in `setup` and never falls back to it.

The question is human-only: an interactive terminal, a typed answer, refused under `AGI_MAESTRO_ROLE=advisor`, and
never exposed over MCP or the HTTP API. **The answer is the consent**: nothing is downloaded, installed or pulled
before it, and the question states exactly what a `yes` would fetch.

## The remote provider (ADR 0021)

The owner may add a provider of their own, reached with an API key. It is one adapter, the OpenAI-compatible
`/embeddings` request: `POST <base>/embeddings` with `{"model", "input": [...]}` and `Authorization: Bearer <key>`.
The presets fill the address and the model:

| preset | address | model |
|---|---|---|
| Cloudflare Workers AI | `https://api.cloudflare.com/client/v4/accounts/<account>/ai/v1` | `@cf/baai/bge-m3` |
| OpenAI | `https://api.openai.com/v1` | `text-embedding-3-small` |
| Google Gemini | `https://generativelanguage.googleapis.com/v1beta/openai` | `gemini-embedding-001` |
| Mistral | `https://api.mistral.ai/v1` | `mistral-embed` |
| Custom | any `https://` address, or `http://` to a loopback address (`127.0.0.0/8`, `::1`, `localhost`) | any |

**The record** is `[embeddings.remote]` of `config.toml` — `name`, `preset`, `base_url`, `model` and `daily_limit` —
written through `config_edit` (the writer the Critical settings path uses, with its read-back check) and never holding
the key. **The key** is `<data directory>/secrets/embeddings-<name>.key`, readable by the owner only, written the way
the webhook's secret is written (`O_EXCL`, `0o600`, `osplatform.restrict_to_user`). It is never shown, logged or put in
a card, an event, a decision record or a report, and no proposal family carries it.

**Adding a provider tests it.** The preview embeds two fixed probe texts and names the vector's size, the time the call
took and what one audit's matching would send — the number of texts, their redacted length, the requests and a rough
token count against the daily limit. Nothing is stored until the commit.

**What leaves the machine** is `finding_text` (already `redact_text`) passed through `redact_for_publish`: the audited
repository, the owner's home directory, the program's data directory, every other absolute machine path and the
operating-system user name are masked. `remote_embeddings.outbound_text` is the one function every path that sends a
finding's text uses — the live merge, the learning pass, the re-embed and the estimates — and
`similarity.space_text` is the one decision of which text a provider is given, so the text a provider embeds is the
text the cache key was built for. A `SEC-SECRETS` finding's snippet is never read, so its value never reaches a
vector. A project whose `embeddings_remote` is `never` sends nothing: it uses the local model, and the
deterministic method when that is not available, and the switch fails closed (any stored value but `allowed`
refuses). Every report names the method that matched, the remote provider and its model included, and a provider
that fell back mid-run is reported as the one that served, with the reason next to it.

**Models do not mix.** The cache stays keyed by `(provider, model, text_hash)`, and a provider or model change
re-embeds the stored findings of the open and recently decided runs (30 days) as the `embeddings_reembed` Engine job;
its preview states the count and the estimated cost. The one exception is measured, never assumed: when the remote
model's family is the local pinned model's family (`bge-m3`), the preview embeds the 20 fixed calibration texts with
both and the two are recorded **interchangeable** only when every pair's cosine is at least 0.99. Interchangeable
providers back each other up and share the cache key family; otherwise they are separate models and there is no backup.

**Limits and failures.** A provider has a daily request limit, set from the preset and counted in
`embedding_remote_usage` like a model call (`agimaestro usage` reports it). When the limit is reached or the provider
fails — a missing key file included — matching uses the interchangeable local provider if there is one and the
deterministic method otherwise, the whole call is made in the fallback's own space (its threshold, its comparison and
its cache), the run's report says so, and the alert `embedding_remote_failed` names the cause. A remote failure never
fails an audit. A read never writes: `status`, `embeddings show` and the GUI's choice document build the provider
without recording anything, and a missing key file is recorded when matching really embeds something, at most once
per run and per day, so the alert's count is the number of attempts and not the number of reads. Removing the
provider deletes its key file and its record and returns the choice to `local`.

### The registry

The program chooses from a pinned table, best quality first. The rank is ours and documented as ours: bge-m3 >
mxbai-embed-large > nomic-embed-text > granite-embedding > all-minilm.

| model:tag | size | license | manifest digest |
|---|---|---|---|
| `bge-m3:567m` | 1157672605 | MIT | `7907646426070047a77226ac3e684fbbe8410524f7b4a74d02837e43f2146bab` |
| `mxbai-embed-large:335m` | 669615493 | Apache-2.0 | `468836162de7f81e041c43663fedbbba921dcea9b9fefea135685a39b2d83dd8` |
| `nomic-embed-text:latest` | 274302450 | Apache-2.0 | `0a109f422b47e3a30ba2b10eca18548e944e8a23073ee3f3e947efcf3c45e59f` |
| `granite-embedding:30m` | 62534804 | Apache-2.0 | `eb4c533ba6f7983afdc681a327251a34667340567bb160adfde1a3e07c468ec7` |
| `all-minilm:22m` | 45960996 | Apache-2.0 | `1b226e2802dbb772b5fc32a58f103ca1804ef7501331012de126ab22f67475ef` |

The manifest digest is the sha256 of the manifest body from
`registry.ollama.ai/v2/library/<name>/manifests/<tag>`. A `:latest` digest can move upstream, which is why the pull is
verified against the pinned digest and a mismatch refuses the model.

**The memory estimate is ours, not the registry's.** The registry publishes no memory need, so the program assumes
three times the download size, and never less than 1 GB, and labels it an estimate wherever it is shown. A candidate
fits when its estimate is at most **half the machine's RAM** and its download plus a quarter of it fits the **free
disk**. The best-ranked candidate that fits is chosen; when none fits, matching stays deterministic and says why. An
unreadable memory or disk figure is not a guess: it is a fallback with the reason.

### What a yes downloads

The question prints one line per item before the answer:

- **the runtime**, only when a runtime will actually be installed or started:
  - an installed binary whose API is stopped: nothing is downloaded, a `yes` starts `ollama serve`;
  - Windows: `winget install --id Ollama.Ollama --version 0.40.21 --exact --silent --accept-package-agreements
    --accept-source-agreements --scope user` when `winget` exists, otherwise `OllamaSetup.exe` from
    `https://github.com/ollama/ollama/releases/download/v0.40.21/OllamaSetup.exe` (size not published);
  - Linux: `ollama-linux-amd64.tar.zst` from the same release (amd64 only; any other architecture refuses with "no
    pinned checksum");
  - macOS: `brew install ollama` when Homebrew exists, otherwise nothing is downloaded and the message points at the
    official app (`https://ollama.com/download/mac`), because no macOS asset has a pinned checksum here. Homebrew
    installs its current formula, which is not the pinned version, so that line names no version.
- **the model**: `name:tag`, its size in bytes and its license, from the Ollama registry. When no model fits, the
  runtime line is not shown: the consent path aborts before anything is downloaded.

A non-loopback `OLLAMA_HOST` refuses before anything is downloaded.

### The install

Only when no runtime is present and no `ollama` binary is installed (an installed binary whose API is stopped is
started, never installed again), and without administrator rights where the platform allows:

- **Windows**: `winget` as above, or the official installer run silently with `/VERYSILENT /NORESTART` (it is an Inno
  Setup installer, so those are its own silent-install switches).
- **Linux**: the pinned archive extracted into `~/.local/share/agi-maestro/ollama` (`$XDG_DATA_HOME` when set), with
  Python's `compression.zstd` when available (3.14+), else the `zstd` binary, else `tar --zstd`, else a refusal with
  the reason. The Python path streams the archive through `tarfile` (`mode="r|"`), so no uncompressed copy is written;
  every member's path and link is validated before it is extracted, whatever the Python version's `filter` support.
  The remote install script is never run.
- **macOS**: `brew install ollama`, or the refusal above.

Every download goes through one helper: HTTPS only, no redirect outside `github.com` and
`objects.githubusercontent.com`, a 4 GiB cap, and the pinned sha256 checked before the file is used. A mismatch
deletes the file and refuses the install. An asset without a pinned checksum is refused with "no pinned checksum"
rather than trusted from a checksum fetched at run time.

### The pull and the verification

`GET /api/tags` is read first: a model that is already installed and whose `digest` is the pinned one is used as it
is, and nothing is pulled — the same check the question's preview makes, so its "nothing is downloaded" is true and a
`:latest` tag that moved upstream is never overwritten. Otherwise `POST /api/pull` pulls the chosen model, then
`GET /api/tags` is read again and the model's `digest` is compared with the pinned manifest digest. A mismatch removes
nothing of the user's, refuses the model and falls back with the reason.

### The runtime

Ollama is present when an `ollama` binary is on `PATH` (or at the platform's default install path) and/or its API
answers on `http://127.0.0.1:11434`. Only loopback is accepted, through the Ollama backend's own
`parse_ollama_host`. A binary whose API does not answer is started with `ollama serve`, detached and without a console
window, and given up to 20 seconds to come up. That start happens only on the consent path: `status` and a
finalization probe read-only and never start a process.

## The cache

`embedding_cache` is keyed by `(provider, model, text_hash)` and stores the vector, never the text. The hash is the
finding's canonical text (`similarity.finding_text`), whatever the provider embedded (`similarity.space_text`): a
provider that sends the outbound text and one that embeds the local text are the same finding, so an
interchangeable pair reads each other's vectors. The local provider's model part is `<name:tag>@<manifest digest>`,
so a model change and a digest change are both a different key and both miss. The deterministic provider skips the
cache: its shingle sets are recomputed in microseconds and storing them would only grow the database.
`maintenance prune` removes the rows older than `[retention] record_days`.

The merge machinery gets its vectors through `similarity.similarity_with_cache`, which embeds a cached provider through
`embed_with_cache` and compares the two vectors by their cosine. `provider_for_choice` hands every provider factory the
connection, and the local provider is chosen by `local_models.local_provider`, which checks the runtime and the
verified model first; nothing outside `similarity.py` and `local_models.py` changes.

Once a model is pulled and its digest verified, the consent path records it as `name:tag@digest` in `app_settings`
(`embedding_model`), and `local_provider` uses that recorded model while it stays present and verified. `choose_model`
runs only when no verified model is recorded, so a free disk that shrank after the pull never makes it choose a
smaller model that was never pulled.
