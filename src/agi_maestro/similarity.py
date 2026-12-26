"""Deterministic similarity for finding matching (ADR 0016 §4).

The program matches two findings of one file by their check family or by the similarity of a short text built
from each finding. This module owns that text, the similarity, and the cache of the vectors a model provider
would compute.

**The provider interface.** :class:`SimilarityProvider` has ``embed(texts) -> vectors`` and
``similarity(a, b) -> float``. Two implementations ship: :class:`DeterministicShingleProvider`, which needs no
dependency, no model and no network, and :class:`OllamaEmbeddingProvider`, the local model provider of ADR 0016 §4,
which embeds through Ollama's ``/api/embed`` and compares two vectors by their cosine. ADR 0021 adds a third, the
owner's own remote provider (``agi_maestro.remote_embeddings.RemoteEmbeddingProvider``), which this module selects
through :func:`provider_for_choice` and never picks itself. The merge machinery asks
:func:`similarity_with_cache` for a similarity, which hands the provider the connection it needs, so nothing outside
this module changes when the provider changes.

**The deterministic method.** The text is normalized (lowercase, punctuation to a space, whitespace collapsed),
then cut into word 3-shingles and character 5-shingles. Each shingle is hashed with BLAKE2b (8 bytes) and the two
sets are unioned, so the metric is the **Jaccard index** of two hashed shingle sets: ``|A & B| / |A | B|``. It is
deterministic (BLAKE2b, never ``hash()``, whose seed changes per process), symmetric, 0 for two texts with nothing
in common and 1 for two identical texts.

**The local model method.** :class:`OllamaEmbeddingProvider` sends the texts to the loopback Ollama API in batches
and compares two vectors by their cosine. Its scores live on a different scale from the Jaccard index, so it carries
its own :data:`MERGE_THRESHOLD_LOCAL`; the provider's ``threshold`` is what the merge compares against.

**The cache.** ``embedding_cache`` is keyed by ``(provider, model, text_hash)`` and stores the vector, never the
text. The hash is the finding's canonical text (:func:`finding_text`), whatever the provider embedded
(:func:`space_text`), so a provider that sends the outbound text and one that embeds the local text are the same
finding and an interchangeable pair reads each other's vectors (ADR 0021 §4).
:class:`DeterministicShingleProvider` **skips** the cache (``uses_cache = False``): its shingle sets are
recomputed in microseconds and storing them would only grow the database, while the cache exists for a model
provider whose vectors are expensive. :func:`similarity_with_cache` is the one path the merge machinery uses: a
provider that uses the cache is embedded through :func:`embed_with_cache` and the two vectors are compared by their
cosine, so a cached provider plugs in without a change outside this module. The cache API is provider-agnostic and
is tested with a fake provider.
"""

from __future__ import annotations

import hashlib
import json
import math
import re
from abc import ABC, abstractmethod
from collections.abc import Callable, Iterable, Mapping, Sequence
from pathlib import Path
from typing import Any

from agi_maestro import redaction
from agi_maestro.db import normalize_rel_path

# The provider names the human's answer can record (ADR 0016 §4, ADR 0021 §1).
PROVIDER_DETERMINISTIC = "deterministic"
PROVIDER_LOCAL = "local"
# The one provider the owner configured (ADR 0021 §2). The program never picks it, never suggests it in `setup` and
# never falls back to it: only the owner's own answer selects it, and `remote_embeddings` builds it.
PROVIDER_REMOTE = "remote"
PROVIDER_CHOICES: tuple[str, ...] = (PROVIDER_DETERMINISTIC, PROVIDER_LOCAL, PROVIDER_REMOTE)

# The name the local model provider records in the cache key and in the reports: the runtime it talks to.
PROVIDER_OLLAMA = "ollama"

# The model name the deterministic provider records in the cache key and in the reports.
DETERMINISTIC_MODEL = "shingles-v1"

# The loopback API the local provider talks to, and the batch size one `/api/embed` call carries.
DEFAULT_OLLAMA_BASE_URL = "http://127.0.0.1:11434"
EMBED_BATCH_SIZE = 32
EMBED_TIMEOUT_SECONDS = 120.0

# What a caller shows when the human answered "yes" but the local provider cannot be used. The reason itself comes
# from `agi_maestro.local_models` (no runtime, no model that fits, a digest mismatch); this is the fallback when the
# module cannot even be imported.
LOCAL_NOT_INSTALLED_NOTICE = "the local provider is not available"

# The similarity at or above which two findings of one file merge (ADR 0016 §4). Calibrated by
# `tests/test_similarity.py` and `tests/test_finding_merge.py`, never guessed:
#
# - the phase 5 pairs (a Semgrep E1 hit and the agent's E2 finding on the same lines; zizmor's and the agent's
#   workflow permission finding) share their whole snippet and score well above it;
# - the labelled set of distinct findings in the same files shares at most a line or two of context and scores
#   well below it.
#
# 0.30 sits between them: the labelled pairs stay at least 0.05 under it and the phase 5 pairs at least 0.05 over
# it, which the tests assert, so a small change of a title or a snippet cannot flip a decision.
MERGE_THRESHOLD = 0.30

# The threshold of the local model provider (ADR 0016 §4). A cosine is not a Jaccard index: two unrelated findings
# of one file still share their file, their check family and a line of context, and an embedding model scores that
# well above 0.30, so the deterministic threshold would merge them. 0.80 is calibrated by
# `tests/test_local_embeddings.py` with a fake provider (the real model is never called in a test): the same-defect
# pairs score at least 0.05 above it and the distinct pairs at least 0.05 below it. The fake proves the decision flips
# at the threshold, not that 0.80 is right for every model: the gate re-checks it on real data, and a model whose
# scores sit elsewhere needs its own calibration.
MERGE_THRESHOLD_LOCAL = 0.80

# The snippet of a finding: its own lines with up to two lines of context on each side, never more than 20 lines
# and never a whole file (ADR 0016 §4).
SNIPPET_MAX_LINES = 20
SNIPPET_CONTEXT_LINES = 2

# A check whose evidence is the secret itself: its snippet is never read, so the value never reaches a vector.
NO_SNIPPET_CHECKS: frozenset[str] = frozenset({"SEC-SECRETS"})

_WORD_SHINGLE_SIZE = 3
_CHAR_SHINGLE_SIZE = 5
_PUNCTUATION = re.compile(r"[^\w\s]+", re.UNICODE)
_WHITESPACE = re.compile(r"\s+")


# --- the text ---------------------------------------------------------------------------------------------------


def normalize_text(text: str) -> str:
    """The text the shingles are cut from: lowercase, punctuation to a space, whitespace collapsed."""
    lowered = str(text or "").lower()
    return _WHITESPACE.sub(" ", _PUNCTUATION.sub(" ", lowered)).strip()


def word_shingles(text: str, size: int = _WORD_SHINGLE_SIZE) -> set[str]:
    """The word ``size``-shingles of an already normalized text; a shorter text is one shingle."""
    words = text.split()
    if not words:
        return set()
    if len(words) < size:
        return {" ".join(words)}
    return {" ".join(words[index:index + size]) for index in range(len(words) - size + 1)}


def char_shingles(text: str, size: int = _CHAR_SHINGLE_SIZE) -> set[str]:
    """The character ``size``-shingles of an already normalized text; a shorter text is one shingle."""
    if not text:
        return set()
    if len(text) < size:
        return {text}
    return {text[index:index + size] for index in range(len(text) - size + 1)}


def _hash_shingle(shingle: str) -> int:
    """One shingle as an integer: BLAKE2b, so the value is the same in every process and every run."""
    return int.from_bytes(hashlib.blake2b(shingle.encode("utf-8"), digest_size=8).digest(), "big")


def shingle_set(text: str) -> frozenset[int]:
    """The hashed shingle set of a text: its word 3-shingles and its character 5-shingles, unioned."""
    normalized = normalize_text(text)
    return frozenset(
        _hash_shingle(shingle)
        for shingle in (word_shingles(normalized) | char_shingles(normalized))
    )


def jaccard(left: Iterable[int], right: Iterable[int]) -> float:
    """The Jaccard index of two sets: 1.0 when both are empty, 0.0 when only one is."""
    first, second = set(left), set(right)
    if not first and not second:
        return 1.0
    if not first or not second:
        return 0.0
    return len(first & second) / len(first | second)


def _as_int(value: Any) -> int | None:
    """A line number, or ``None`` when the value is not a whole number."""
    if value is None or isinstance(value, bool):
        return None
    try:
        return int(value)
    except (TypeError, ValueError):
        return None


def finding_snippet(finding: Mapping[str, Any], repo_path: Path | None) -> str:
    """At most 20 lines around the finding's own lines, read from the repository and redacted (ADR 0016 §4).

    No snippet is read for ``SEC-SECRETS`` (its evidence is the secret) or for a path
    ``is_forbidden_secret_or_db_file`` refuses, and never for a whole file: the read stops at the last line of the
    window. A file that cannot be read, a finding without a location and a repository the caller did not pass all
    give ``""``, so the text falls back to the title, the check and the file.
    """
    from agi_maestro.executor import is_forbidden_secret_or_db_file
    from agi_maestro.verification import resolve_repo_file_for_reading

    check_id = str(finding.get("check_id") or "").strip().upper()
    if check_id in NO_SNIPPET_CHECKS:
        return ""
    rel_path = normalize_rel_path(str(finding.get("file_path") or ""))
    if not rel_path or repo_path is None:
        return ""
    if is_forbidden_secret_or_db_file(rel_path):
        return ""
    start = _as_int(finding.get("line_start"))
    if start is None or start < 1:
        return ""
    end = _as_int(finding.get("line_end")) or start
    if end < start:
        end = start
    target = resolve_repo_file_for_reading(Path(repo_path), rel_path)
    if target is None:
        return ""
    first = max(1, start - SNIPPET_CONTEXT_LINES)
    last = min(end + SNIPPET_CONTEXT_LINES, first + SNIPPET_MAX_LINES - 1)
    lines: list[str] = []
    try:
        with target.open("r", encoding="utf-8", errors="replace") as handle:
            for number, line in enumerate(handle, start=1):
                if number < first:
                    continue
                if number > last:
                    break
                lines.append(line.rstrip("\n").rstrip("\r"))
    except OSError:
        return ""
    return redaction.redact_text("\n".join(lines))


def finding_text(finding: Mapping[str, Any], repo_path: Path | None = None) -> str:
    """The text a finding is embedded as: its title, its check id and its file, then its snippet (ADR 0016 §4)."""
    title = " ".join(str(finding.get("title") or "").split())
    check_id = str(finding.get("check_id") or "").strip()
    file_path = normalize_rel_path(str(finding.get("file_path") or ""))
    header = " | ".join(part for part in (title, check_id, file_path) if part)
    snippet = finding_snippet(finding, repo_path)
    return f"{header}\n{snippet}" if snippet else header


def space_text(
    local_text: str,
    provider: SimilarityProvider | None = None,
    *,
    repo_path: Path | None = None,
    home: Any = None,
    data_dir: Any = None,
) -> str:
    """One finding's local text in the space of the provider that embeds it (ADR 0021 §3).

    A provider that sends its text off the machine (``outbound``) is given
    ``remote_embeddings.outbound_from_text`` — the redacted text — and every other provider is given the local text,
    which is what the deterministic method's threshold was calibrated on. ``local_text`` is :func:`finding_text`'s
    answer, so a caller that already built it (the merge reads a snippet once) does not read the file again.
    """
    if bool(getattr(provider, "outbound", False)):
        from agi_maestro import remote_embeddings

        return remote_embeddings.outbound_from_text(
            local_text, repo_path, home=home, data_dir=data_dir
        )
    return local_text


def embedding_text(
    finding: Mapping[str, Any],
    repo_path: Path | None = None,
    provider: SimilarityProvider | None = None,
    *,
    home: Any = None,
    data_dir: Any = None,
) -> str:
    """The text a finding is embedded as, in the space of the provider that embeds it (ADR 0021 §3).

    One function for every path that builds a finding's text — the live merge, the learning pass, the re-embed and
    the estimates — so the cache key hashes exactly what was sent, whatever the provider. A provider that sends its
    text off the machine is given ``remote_embeddings.outbound_text``; every other provider is given
    :func:`finding_text`.
    """
    return space_text(
        finding_text(finding, repo_path), provider, repo_path=repo_path, home=home, data_dir=data_dir
    )


# --- the providers ----------------------------------------------------------------------------------------------


class SimilarityProvider(ABC):
    """One way to turn a text into a vector and to compare two texts (ADR 0016 §4).

    ``name`` and ``model`` are the first two parts of the cache key, so a provider that changes its model never
    reads a vector the old one wrote. ``uses_cache`` says whether :func:`embed_with_cache` stores its vectors.
    ``threshold`` is the similarity at or above which two findings of one file merge: a provider whose scores live on
    another scale carries its own, and the merge compares against the provider's, never against a global constant.
    ``cache_partners`` are the providers whose cached vectors this one may read, because they were measured
    interchangeable with it (ADR 0021 §4): a vector either wrote is the other's.
    """

    name: str = ""
    model: str = ""
    uses_cache: bool = False
    threshold: float = MERGE_THRESHOLD
    cache_partners: tuple["SimilarityProvider", ...] = ()

    @abstractmethod
    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        """One vector per text, in the order the texts were given."""

    @abstractmethod
    def similarity(self, left: str, right: str) -> float:
        """How similar two texts are, from 0.0 to 1.0."""


class DeterministicShingleProvider(SimilarityProvider):
    """Hashed word 3-shingles and character 5-shingles, compared by the Jaccard index (ADR 0016 §4).

    ``embed`` returns each text's sorted hashed shingle set as a vector, so the interface is the same one a model
    provider implements; ``similarity`` is the Jaccard index of two such sets, which is the metric this provider
    defines. It skips the cache: see the module docstring.
    """

    name = PROVIDER_DETERMINISTIC
    model = DETERMINISTIC_MODEL
    uses_cache = False
    threshold = MERGE_THRESHOLD

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        return [[float(value) for value in sorted(shingle_set(text))] for text in texts]

    def similarity(self, left: str, right: str) -> float:
        return jaccard(shingle_set(left), shingle_set(right))


def _ollama_http() -> Any:
    """The loopback HTTP call the local provider uses: the runtime module's own, imported lazily (no import cycle)."""
    from agi_maestro import local_models

    return local_models.default_http


def _loopback_base_url(base_url: str) -> str:
    """The loopback base URL, refusing anything else: the text of a finding never leaves this machine."""
    from agi_maestro.backends.ollama import parse_ollama_host

    resolved, is_loopback, note = parse_ollama_host(str(base_url or DEFAULT_OLLAMA_BASE_URL))
    if not is_loopback:
        raise ValueError(f"the Ollama API must be on loopback: {note or resolved}")
    return resolved.rstrip("/")


def _finite_vector(values: Any) -> list[float] | None:
    """One vector as a list of finite floats, or ``None`` when it is not one (a NaN is never a coordinate)."""
    if not isinstance(values, (list, tuple)) or not values:
        return None
    vector: list[float] = []
    for value in values:
        if isinstance(value, bool) or not isinstance(value, (int, float)):
            return None
        try:
            number = float(value)
        except (OverflowError, ValueError):
            return None
        if not math.isfinite(number):
            return None
        vector.append(number)
    return vector


class OllamaEmbeddingProvider(SimilarityProvider):
    """The local model provider: Ollama's ``/api/embed``, cached, compared by cosine (ADR 0016 §4).

    ``model`` is a :class:`agi_maestro.local_models.LocalModel` (or anything with ``ref`` and ``digest``): the cache
    key's model part is ``<name:tag>@<manifest digest>``, so a model whose digest moved upstream never reads a vector
    the old one wrote. ``embed`` sends the texts in batches of :data:`EMBED_BATCH_SIZE`; a batch the API refuses
    yields an empty vector per text and records the reason in ``last_error``, so a merge pass degrades to "no match"
    instead of aborting the finalization. ``similarity`` is the cosine of the two vectors. A ``base_url`` that is not
    loopback is refused: the text of a finding never leaves this machine.
    """

    name = PROVIDER_OLLAMA
    uses_cache = True
    threshold = MERGE_THRESHOLD_LOCAL

    def __init__(
        self,
        model: Any,
        base_url: str = "",
        *,
        http: Any = None,
        batch_size: int = EMBED_BATCH_SIZE,
    ) -> None:
        self.ref = str(getattr(model, "ref", "") or model or "").strip()
        self.digest = str(getattr(model, "digest", "") or "").strip()
        self.model = f"{self.ref}@{self.digest}" if self.digest else self.ref
        self.base_url = _loopback_base_url(base_url)
        self._http = http
        self._batch_size = max(1, int(batch_size))
        self.last_error = ""

    def _call(self, method: str, url: str, body: dict[str, Any] | None,
              timeout: float) -> tuple[int, Any, str]:
        """One HTTP call through the injected transport, with a transport failure turned into status 0."""
        try:
            call = self._http if self._http is not None else _ollama_http()
            return call(method, url, body, timeout)
        except Exception as exc:  # noqa: BLE001 - a transport failure is a status 0, never a crash
            return 0, None, redaction.sanitize_exception(exc)

    def _embed_batch(self, texts: Sequence[str]) -> list[list[float]]:
        """One ``/api/embed`` call: one vector per text, or an empty vector each when the call fails."""
        status, data, err = self._call(
            "POST",
            f"{self.base_url}/api/embed",
            {"model": self.ref, "input": list(texts)},
            EMBED_TIMEOUT_SECONDS,
        )
        if status != 200 or not isinstance(data, dict):
            self.last_error = f"the Ollama API did not embed the texts: {err or f'HTTP {status}'}"
            return [[] for _ in texts]
        raw = data.get("embeddings")
        if not isinstance(raw, list) or len(raw) != len(texts):
            self.last_error = "the Ollama API answered with a different number of embeddings than texts"
            return [[] for _ in texts]
        vectors: list[list[float]] = []
        dimensions = 0
        for item in raw:
            vector = _finite_vector(item)
            if vector is None:
                self.last_error = "the Ollama API answered with an embedding that is not a list of finite numbers"
                return [[] for _ in texts]
            if dimensions and len(vector) != dimensions:
                self.last_error = "the Ollama API answered with embeddings of different dimensions"
                return [[] for _ in texts]
            dimensions = len(vector)
            vectors.append(vector)
        return vectors

    def embed(self, texts: Sequence[str]) -> list[list[float]]:
        vectors: list[list[float]] = []
        for start in range(0, len(texts), self._batch_size):
            vectors.extend(self._embed_batch(texts[start:start + self._batch_size]))
        return vectors

    def similarity(self, left: str, right: str) -> float:
        vectors = self.embed([left, right])
        if len(vectors) != 2:
            return 0.0
        return cosine_similarity(vectors[0], vectors[1])


# The factory each stored choice selects. A provider that needs the database receives it here; the local provider
# is chosen by `provider_for_choice` itself, because it must first check the runtime and the verified model.
PROVIDER_FACTORIES: dict[str, Callable[[Any], SimilarityProvider]] = {
    PROVIDER_DETERMINISTIC: lambda conn: DeterministicShingleProvider(),
}


def provider_for_choice(
    choice: str | None,
    *,
    conn: Any | None = None,
    runtime: Any | None = None,
    home: Any | None = None,
) -> tuple[SimilarityProvider, str]:
    """The provider a stored choice selects, and the notice the caller shows (ADR 0016 §4, ADR 0021 §5).

    ``local`` is the local model provider when the runtime and a verified model are present; otherwise matching uses
    the deterministic method and the notice is the reason (no runtime, no model that fits, a digest mismatch). A
    factory registered in :data:`PROVIDER_FACTORIES` under ``local`` wins, which is how a test plugs in a fake. An
    unanswered or unknown choice is the deterministic method with no notice, because the caller adds the
    "``agimaestro embeddings set`` can change it" sentence itself.

    ``remote`` is the one provider the owner configured (ADR 0021 §2): ``remote_embeddings.provider_for_choice``
    builds it, and a provider that is not configured, whose key file is missing or whose daily limit is reached falls
    back to the interchangeable local provider or to the deterministic method with the reason as the notice. The
    program never selects it itself.

    ``conn`` is the database a cached provider reads and fills ``embedding_cache`` through. ``runtime`` is the
    detection result a caller already has (or a test's fake); without it the runtime is probed, read-only. ``home`` is
    the data directory the remote provider's key file lives in; without it the platform's default is used.
    """
    name = str(choice or "").strip().lower()
    if name == PROVIDER_LOCAL:
        factory = PROVIDER_FACTORIES.get(PROVIDER_LOCAL)
        if factory is not None:
            return factory(conn), ""
        try:
            from agi_maestro import local_models
        except Exception:  # noqa: BLE001 - a missing module is a fallback with a reason, never a crash
            return DeterministicShingleProvider(), LOCAL_NOT_INSTALLED_NOTICE
        provider, reason = local_models.local_provider(conn=conn, runtime=runtime)
        if provider is None:
            return DeterministicShingleProvider(), reason or LOCAL_NOT_INSTALLED_NOTICE
        return provider, ""
    if name == PROVIDER_REMOTE:
        try:
            from agi_maestro import remote_embeddings
        except Exception:  # noqa: BLE001 - a missing module is a fallback with a reason, never a crash
            return DeterministicShingleProvider(), LOCAL_NOT_INSTALLED_NOTICE
        return remote_embeddings.provider_for_choice(conn, home=home)
    factory = PROVIDER_FACTORIES.get(name) or PROVIDER_FACTORIES[PROVIDER_DETERMINISTIC]
    return factory(conn), ""


# --- the cache --------------------------------------------------------------------------------------------------


def text_hash(text: str) -> str:
    """The cache key's third part: the sha256 of the text, so the text itself is never stored."""
    return hashlib.sha256(str(text or "").encode("utf-8")).hexdigest()


def cache_identity(provider: SimilarityProvider) -> tuple[str, str]:
    """The ``(provider, model)`` pair a provider's vectors are stored under: the one that serves now.

    A provider that hands over to a backup (ADR 0021 §5) keeps its own name while the backup serves, so the pair is
    read from ``serving``/``serving_model`` when the provider carries them: a vector of the local model's space is
    never stored under the remote model's key.
    """
    name = str(getattr(provider, "serving", "") or getattr(provider, "name", ""))
    model = str(getattr(provider, "serving_model", "") or getattr(provider, "model", ""))
    return (name, model)


def cache_key(
    provider: SimilarityProvider, text: str, *, digest: str | None = None
) -> tuple[str, str, str]:
    """``(provider, model, text_hash)``: the cache's primary key for one text and one provider.

    ``digest`` is the key's third part when the caller already computed it (the re-embed's plan does); without it the
    text's own hash is used.
    """
    return (*cache_identity(provider), str(digest) if digest is not None else text_hash(text))


def _cache_identities(provider: SimilarityProvider) -> list[tuple[str, str]]:
    """The pairs a lookup reads: the provider's own, then its interchangeable partners' (ADR 0021 §4)."""
    identities = [cache_identity(provider)]
    for partner in getattr(provider, "cache_partners", ()) or ():
        identity = cache_identity(partner)
        if identity not in identities:
            identities.append(identity)
    return identities


def get_cached_vector(
    conn: Any, provider: SimilarityProvider, text: str, *, digest: str | None = None
) -> list[float] | None:
    """The cached vector of one text, or ``None`` when the cache has none (or the row is unreadable).

    A provider measured interchangeable with another reads that one's vectors too: the two are the same model in two
    places, so a vector either wrote is the other's and a provider change re-embeds nothing (ADR 0021 §4).

    ``digest`` is the key's third part when the caller keys by the finding's canonical text instead of the text it
    embeds (:func:`embedding_text`): a provider that sends the outbound text and one that embeds the local text are
    the same finding, so an interchangeable pair hashes the same key in both spaces.
    """
    key = str(digest) if digest is not None else text_hash(text)
    for name, model in _cache_identities(provider):
        row = conn.execute(
            "SELECT vector_json FROM embedding_cache WHERE provider=? AND model=? AND text_hash=?",
            (name, model, key),
        ).fetchone()
        if row is None:
            continue
        try:
            data = json.loads(str(row["vector_json"]))
        except (TypeError, ValueError):
            continue
        if not isinstance(data, list):
            continue
        try:
            return [float(value) for value in data]
        except (TypeError, ValueError):
            continue
    return None


def store_cached_vector(
    conn: Any,
    provider: SimilarityProvider,
    text: str,
    vector: Sequence[float],
    *,
    digest: str | None = None,
) -> None:
    """Store one vector under ``(provider, model, text_hash)``; the text itself is never written.

    ``digest`` is the key's third part, as :func:`get_cached_vector` takes it.
    """
    values = [float(value) for value in vector]
    conn.execute(
        """INSERT INTO embedding_cache(provider, model, text_hash, vector_json, dimensions)
           VALUES(?, ?, ?, ?, ?)
           ON CONFLICT(provider, model, text_hash) DO UPDATE SET
               vector_json=excluded.vector_json,
               dimensions=excluded.dimensions,
               created_at=datetime('now')""",
        (*cache_key(provider, text, digest=digest), json.dumps(values), len(values)),
    )


def _embed_with_cache_once(
    conn: Any, provider: SimilarityProvider, texts: Sequence[str], digests: Sequence[str]
) -> list[list[float]]:
    """One pass of :func:`embed_with_cache`, in the space the provider serves at the start of the pass."""
    if not provider.uses_cache:
        return provider.embed(texts)
    vectors: list[list[float] | None] = []
    missing: list[str] = []
    for index, text in enumerate(texts):
        cached = get_cached_vector(conn, provider, text, digest=digests[index])
        vectors.append(cached)
        if cached is None:
            missing.append(text)
    if missing:
        fresh = provider.embed(missing)
        by_text = dict(zip(missing, fresh))
        # A provider may fall back while it embeds (ADR 0021 §5): the remote one hands over to the interchangeable
        # local provider, which shares the cache key family, or to the deterministic method, which does not. The flag
        # is read again here, so a vector of another model is never stored under this provider's key.
        store = bool(provider.uses_cache)
        for index, text in enumerate(texts):
            if vectors[index] is None:
                vector = by_text.get(text)
                if not vector:
                    # A provider that could not embed the text answers with an empty vector: it is not a vector, so
                    # it is never stored (a stored empty vector would be a permanent cache hit with no similarity).
                    continue
                if store:
                    store_cached_vector(conn, provider, text, vector, digest=digests[index])
                vectors[index] = [float(value) for value in vector]
    return [vector if vector is not None else [] for vector in vectors]


def embed_with_cache(
    conn: Any,
    provider: SimilarityProvider,
    texts: Sequence[str],
    *,
    digests: Sequence[str] | None = None,
) -> list[list[float]]:
    """Embed ``texts``, reading and filling the cache when the provider uses it (ADR 0016 §4).

    A provider that skips the cache (the deterministic one) is embedded directly and writes nothing. A provider
    that uses it is asked only for the texts the cache does not hold, and every fresh vector is stored, so a second
    call with the same texts reads them all back.

    ``digests`` are the cache keys' third parts, aligned with ``texts``: a caller that keys by the finding's
    canonical text passes them, so a provider that sends the outbound text and one that embeds the local text read
    each other's vectors (ADR 0021 §4). Without them the key is the text's own hash.

    A provider that falls back while it embeds (ADR 0021 §5) changes the space its vectors live in. The whole call is
    then made again with the provider that serves now, so a cached vector of the remote model's space is never
    returned next to a fresh one of the deterministic method's.
    """
    keys = list(digests) if digests is not None else [text_hash(text) for text in texts]
    if len(keys) != len(texts):
        raise ValueError("digests must name one cache key per text")
    before = _space(provider)
    vectors = _embed_with_cache_once(conn, provider, texts, keys)
    if _space(provider) == before:
        return vectors
    return _embed_with_cache_once(conn, provider, texts, keys)


def cosine_similarity(left: Sequence[float], right: Sequence[float]) -> float:
    """The cosine of two vectors, from 0.0 to 1.0: 0.0 when either is empty, of another length or not finite.

    A coordinate that is not a finite float (a NaN, an infinity, a string) is not a vector: the answer is 0.0, never
    a value computed from it. ``min(1.0, float('nan'))`` is 1.0 in Python, so a NaN that reached the arithmetic would
    score a perfect match and merge two unrelated findings.
    """
    first = _finite_vector(left)
    second = _finite_vector(right)
    if first is None or second is None or len(first) != len(second):
        return 0.0
    dot = sum(a * b for a, b in zip(first, second))
    first_norm = math.sqrt(sum(value * value for value in first))
    second_norm = math.sqrt(sum(value * value for value in second))
    if not first_norm or not second_norm:
        return 0.0
    ratio = dot / (first_norm * second_norm)
    if not math.isfinite(ratio):
        # Finite coordinates can still overflow once squared or multiplied (1e200 * 1e200): no score from that.
        return 0.0
    return max(0.0, min(1.0, ratio))


def _space(provider: SimilarityProvider) -> tuple[str, str, bool]:
    """The space a provider's vectors live in now: the serving identity and whether it is cached.

    A provider that hands over to a backup mid-call (ADR 0021 §5) changes its space: the remote model's cosine and the
    deterministic method's Jaccard index are not comparable, and a vector of one is never compared with a vector of
    the other.
    """
    name, model = cache_identity(provider)
    return (name, model, bool(getattr(provider, "uses_cache", False)))


def _similarity_once(
    conn: Any | None,
    provider: SimilarityProvider,
    left: str,
    right: str,
    digests: Sequence[str] | None = None,
) -> float:
    """One comparison, through the provider and its cache, in the space it serves at the start of the call."""
    if not provider.uses_cache:
        return provider.similarity(left, right)
    if conn is None:
        vectors = provider.embed([left, right])
    else:
        vectors = embed_with_cache(conn, provider, [left, right], digests=digests)
    if not provider.uses_cache:
        # The provider fell back to one that does not cache while it embedded: its vectors are another space's, and
        # the whole call is made again in that space.
        return provider.similarity(left, right)
    if len(vectors) != 2:
        return 0.0
    return cosine_similarity(vectors[0], vectors[1])


def similarity_with_cache(
    conn: Any | None,
    provider: SimilarityProvider,
    left: str,
    right: str,
    *,
    digests: Sequence[str] | None = None,
) -> float:
    """How similar two texts are, through the provider and its cache (ADR 0016 §4).

    A provider that skips the cache answers directly, as the deterministic one does. A provider that uses it is
    embedded through :func:`embed_with_cache`, so a vector the cache already holds is never recomputed, and the two
    vectors are compared by their cosine. ``conn`` may be ``None`` for a caller without a database: the provider is
    then asked directly and nothing is cached.

    ``digests`` are the two cache keys' third parts, as :func:`embed_with_cache` takes them: a caller that keys by
    each finding's canonical text passes them, so an interchangeable pair reads the same vectors in both spaces
    (ADR 0021 §4).

    A provider that falls back while it embeds (ADR 0021 §5) changes the space its vectors live in: the answer is
    then the fallback's own similarity, never a cosine of two vectors of different spaces.
    """
    return _similarity_once(conn, provider, left, right, digests)
