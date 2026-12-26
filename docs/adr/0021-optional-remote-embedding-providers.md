# ADR 0021: Optional remote embedding providers

- **Status:** accepted (2026-12-16, by the owner)
- **Date:** 2026-12-16
- **Amends:** [ADR 0016](0016-additions.md) §4 ("No remote embedding provider. No key is held for one.")

## Context

ADR 0016 §4 gave finding matching two methods: a local embedding model (Ollama, `bge-m3`, pinned by digest), and
deterministic similarity. It refused every remote provider: an embedded text is a finding's title, check, file and a
redacted snippet, and the program would hold no key.

The owner asked (2026-12-16) to keep the local model as the default, but to let the owner add other providers by
their own choice: a provider reached with an API key, or the Workers AI `bge-m3` of the owner's Cloudflare account.

## Decision

### 1. The choices

| Choice | What it is | Default |
|---|---|---|
| `local` | Ollama with the pinned model (ADR 0016 §4) | yes, as before |
| `deterministic` | shingles over the normalized text | |
| `remote` | one provider the owner configured (§2) | never chosen by the program |

The program never picks `remote` itself, never suggests it in `setup`, and never falls back to it. Only the owner sets
it, with the password, from the Settings screen or `agimaestro embeddings set --remote <name>`.

### 2. A remote provider

**One adapter, OpenAI-compatible.** A remote provider is the `/embeddings` request of the OpenAI API. Presets fill
the address and the model:

| Preset | Address | Model |
|---|---|---|
| Cloudflare Workers AI | `https://api.cloudflare.com/client/v4/accounts/<account>/ai/v1` | `@cf/baai/bge-m3` |
| OpenAI | `https://api.openai.com/v1` | `text-embedding-3-small` |
| Google Gemini | `https://generativelanguage.googleapis.com/v1beta/openai` | `gemini-embedding-001` |
| Mistral | `https://api.mistral.ai/v1` | `mistral-embed` |
| Custom | any `https://` address, or `http://` to a loopback address (`127.0.0.0/8`, `::1`, `localhost`) | any |

**The record.** A provider has a name, its address, its model and its key. It is stored in `[embeddings.remote]` of
`config.toml`, without the key.

**The key:**

- It lives in its own file under the data directory, readable by the owner only. It is written the way the webhook's
  secret is written (ADR 0019 §2.4).
- It is never shown, logged or put in a card, and no proposal family carries it.
- It is entered in the Settings screen. The family is `embeddings.provider_set`, Off-machine (the password), and a
  secret family, so the advisor can never propose it.

**Adding a provider tests it.** Its preview embeds two fixed probe texts. It names the vector size, the time taken,
and what one audit's matching would send:

- the number of texts;
- their redacted form's length;
- an estimate of the provider's cost or quota.

Nothing is stored until the commit.

### 3. What leaves the machine

- The same text ADR 0016 §4 embeds, after `redact_text`. A provider is never sent a `SEC-SECRETS` snippet or a
  forbidden path's snippet.
- The address, the owner's user name and the absolute paths of the machine are also masked before the text is sent.
- **A per-project switch:** `embeddings_remote` (`allowed`, the default when a provider is set, or `never`). It is a
  project setting (Critical). A project set to `never` uses the local model, and if that is not available it uses
  deterministic similarity.
- **Every report says which method matched**, as before, naming the remote provider and its model.

### 4. Models do not mix

- Vectors of different models cannot be compared. The cache stays keyed by `(provider, model, text_hash)`.
- Changing the provider or the model re-embeds the stored findings it needs: those of open and recently decided
  runs. This runs as an Engine job, `embeddings_reembed`. Its preview states the count and the estimated cost.
- **One exception, measured, never assumed: the same model in two places.** For example, Cloudflare's `bge-m3` and
  Ollama's pinned `bge-m3`.
  - When the owner adds a remote provider whose model has the same name as the local one, its preview embeds a fixed
    calibration set of 20 texts with both.
  - Only when every pair's cosine similarity is at least 0.99 are the two recorded as **interchangeable**.
  - Interchangeable providers back each other up: while the remote one is unreachable or out of quota, the local one
    serves, and the cache is shared.
  - Otherwise they are separate models, and there is no backup.

### 5. Limits and failures

- **A remote provider has a daily request limit.** It is a setting, set from the preset (Cloudflare: within the free
  plan's daily neurons), and counted in the program's usage like model calls.
- **When the limit is reached, or the provider fails:**
  - matching uses the interchangeable local provider if there is one;
  - otherwise it uses deterministic similarity for that run;
  - the run's report says so;
  - an alert names the cause.

  A remote failure never fails an audit.
- **Removing the provider** deletes its key file and its record, and returns the choice to `local`.

## Consequences

- Finding text, redacted, can leave the machine, but only after the owner configured a provider with the password. A
  project can always refuse it.
- The program holds a key for the first time outside the webhook. It is held like the webhook's: one owner-only file,
  never shown.
- The default does not change: a new installation asks the ADR 0016 question and uses the local model.

## What the gate checks

- The default stays `local`; no path chooses `remote` but the owner's password commit.
- The key file is owner-only and appears in no answer, log, card or report.
- The text sent is redacted, and a `never` project sends nothing.
- Changing the model re-embeds; mixed-model vectors are never compared.
- The interchangeability is measured and recorded, and the backup works only between interchangeable providers.
- The limit and a failure fall back without failing the audit.
