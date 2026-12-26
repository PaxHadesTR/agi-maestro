"""The deterministic similarity of ADR 0016 §4: the text, the shingles, the threshold and the cache.

Every test here is pure: no model, no network, no tool binary. The repository the snippets are read from is a
throw-away directory under ``tmp_path``, and the cache is a throw-away database.

The two labelled sets are the calibration the ADR asks for. ``PHASE_FIVE_PAIRS`` are the pairs the phase 5 gate left
as two findings (a Semgrep E1 hit and the agent's E2 command injection on the same lines; zizmor's and the agent's
workflow permission finding): they must score at or above ``MERGE_THRESHOLD``. ``LABELLED_PAIRS`` are distinct
findings of the same files, three to five lines apart, with different check families: they must score below it. The
margin on each side is asserted, so the threshold is never a guess.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parent))

from agi_maestro import similarity  # noqa: E402
from agi_maestro.db import connect, initialize  # noqa: E402
from agi_maestro.similarity import (  # noqa: E402
    MERGE_THRESHOLD,
    DeterministicShingleProvider,
    char_shingles,
    finding_snippet,
    finding_text,
    jaccard,
    normalize_text,
    shingle_set,
    word_shingles,
)

APP_PY = (
    "import subprocess\n"
    "\n"
    "def run(cmd):\n"
    "    # The command comes from the request body.\n"
    "    subprocess.run(cmd, shell=True)\n"
    "\n"
    "def load(path):\n"
    "    with open(path) as handle:\n"
    "        return handle.read()\n"
    "\n"
    "def save(path, data):\n"
    "    with open(path, 'w') as handle:\n"
    "        handle.write(data)\n"
    "\n"
    "def retry(fn):\n"
    "    try:\n"
    "        return fn()\n"
    "    except Exception:\n"
    "        pass\n"
)

WORKFLOW = (
    "name: CI\n"
    "on: pull_request_target\n"
    "jobs:\n"
    "  test:\n"
    "    runs-on: ubuntu-latest\n"
    "    permissions: write-all\n"
    "    steps:\n"
    "      - uses: actions/checkout@v4\n"
    '      - run: echo "${{ github.event.pull_request.title }}"\n'
    "      - run: docker build -t app .\n"
    "        env:\n"
    "          TOKEN: ${{ secrets.TOKEN }}\n"
    "      - run: npm ci\n"
    "      - run: npm test\n"
    "      - run: echo done\n"
)

WORKFLOW_PATH = ".github/workflows/ci.yml"


def _repo(tmp_path: Path) -> Path:
    """A throw-away repository with the two files the fixtures cite."""
    repo = tmp_path / "repo"
    (repo / "src").mkdir(parents=True)
    (repo / ".github" / "workflows").mkdir(parents=True)
    (repo / "src" / "app.py").write_text(APP_PY, encoding="utf-8")
    (repo / WORKFLOW_PATH).write_text(WORKFLOW, encoding="utf-8")
    return repo


def _finding(**over: Any) -> dict[str, Any]:
    item: dict[str, Any] = {
        "finding_id": "F-1",
        "title": "Command injection through shell=True in run()",
        "check_id": "SEC-INJECTION",
        "file_path": "src/app.py",
        "line_start": 4,
        "line_end": 5,
    }
    item.update(over)
    return item


# The phase 5 gate's pairs: a tool's E1 hit and the agent's E2 finding on the same defect.
PHASE_FIVE_PAIRS: tuple[tuple[dict[str, Any], dict[str, Any]], ...] = (
    (
        _finding(
            finding_id="F-SEMGREP",
            title="python.lang.security.audit.subprocess-shell-true: subprocess call with shell=True "
                  "(src/app.py:5)",
        ),
        _finding(finding_id="F-AGENT-INJECTION", title="Command injection through shell=True in run()"),
    ),
    (
        _finding(
            finding_id="F-ZIZMOR",
            title="excessive-permissions: workflow does not set permissions (.github/workflows/ci.yml:6)",
            check_id="INFRA-CI-SECURITY",
            file_path=WORKFLOW_PATH,
            line_start=6,
            line_end=7,
        ),
        _finding(
            finding_id="F-AGENT-PERMISSIONS",
            title="Workflow grants write-all permissions to every job",
            check_id="INFRA-CI-SECURITY",
            file_path=WORKFLOW_PATH,
            line_start=6,
            line_end=7,
        ),
    ),
)

# Distinct findings of the same files, three to five lines apart, with different check families: none of them is one
# defect, so none of them may merge.
LABELLED_PAIRS: tuple[tuple[dict[str, Any], dict[str, Any]], ...] = (
    (
        _finding(finding_id="L1A", title="Command injection through shell=True in run()"),
        _finding(finding_id="L1B", title="The retry loop swallows every exception",
                 check_id="BUG-ERRORS", line_start=9, line_end=10),
    ),
    (
        _finding(finding_id="L2A", title="Command injection through shell=True in run()"),
        _finding(finding_id="L2B", title="The file handle is never closed on the error path",
                 check_id="BUG-RESOURCE", line_start=10, line_end=11),
    ),
    (
        _finding(finding_id="L3A", title="The retry loop swallows every exception",
                 check_id="BUG-ERRORS", line_start=9, line_end=10),
        _finding(finding_id="L3B", title="The file handle is never closed on the error path",
                 check_id="BUG-RESOURCE", line_start=15, line_end=16),
    ),
    (
        _finding(finding_id="L4A", title="The file handle is never closed on the error path",
                 check_id="BUG-RESOURCE", line_start=12, line_end=13),
        _finding(finding_id="L4B", title="Two writers share the same buffer without a lock",
                 check_id="BUG-CONCURRENCY", line_start=17, line_end=18),
    ),
    (
        _finding(finding_id="L5A", title="The request body is written to the log verbatim",
                 check_id="SEC-EXPOSURE", line_start=4, line_end=4),
        _finding(finding_id="L5B", title="The amount comparison is off by one",
                 check_id="BUG-LOGIC", line_start=8, line_end=8),
    ),
    (
        _finding(finding_id="L6A", title="The documented return type does not match the code",
                 check_id="ARCH-CONTRACTS", line_start=9, line_end=9),
        _finding(finding_id="L6B", title="The test asserts nothing",
                 check_id="TEST-VACUOUS", line_start=13, line_end=13),
    ),
    (
        _finding(finding_id="L7A", title="Workflow grants write-all permissions to every job",
                 check_id="INFRA-CI-SECURITY", file_path=WORKFLOW_PATH, line_start=6, line_end=7),
        _finding(finding_id="L7B", title="The image is built as root",
                 check_id="INFRA-CONTAINER", file_path=WORKFLOW_PATH, line_start=11, line_end=12),
    ),
    (
        _finding(finding_id="L8A", title="Workflow grants write-all permissions to every job",
                 check_id="INFRA-CI-SECURITY", file_path=WORKFLOW_PATH, line_start=6, line_end=7),
        _finding(finding_id="L8B", title="The list has no empty state",
                 check_id="UI-STATES", file_path=WORKFLOW_PATH, line_start=12, line_end=13),
    ),
    (
        _finding(finding_id="L9A", title="The compose file has no health check",
                 check_id="INFRA-CONFIG", file_path=WORKFLOW_PATH, line_start=10, line_end=11),
        _finding(finding_id="L9B", title="The image is built as root",
                 check_id="INFRA-CONTAINER", file_path=WORKFLOW_PATH, line_start=15, line_end=15),
    ),
    (
        _finding(finding_id="L10A", title="The repository has no CI configuration",
                 check_id="TEST-CI", file_path=WORKFLOW_PATH, line_start=6, line_end=6),
        _finding(finding_id="L10B", title="The Terraform bucket is public",
                 check_id="INFRA-IAC", file_path=WORKFLOW_PATH, line_start=10, line_end=10),
    ),
    (
        _finding(finding_id="L11A", title="The list query runs once per row",
                 check_id="PERF-HOTPATH", file_path=WORKFLOW_PATH, line_start=7, line_end=8),
        _finding(finding_id="L11B", title="The module imports the layer above it",
                 check_id="ARCH-STRUCTURE", file_path=WORKFLOW_PATH, line_start=12, line_end=13),
    ),
    (
        _finding(finding_id="L12A", title="The dependency has a known vulnerability",
                 check_id="SEC-DEPS", file_path=WORKFLOW_PATH, line_start=6, line_end=6),
        _finding(finding_id="L12B", title="The timestamp is stored without a time zone",
                 check_id="BUG-DATA", file_path=WORKFLOW_PATH, line_start=11, line_end=11),
    ),
)


class FakeModelProvider(similarity.SimilarityProvider):
    """A stand-in for the local model provider of a later pull request: a dense vector and a cosine.

    It records every ``embed`` call, so a test can tell a cache hit (no call) from a miss (one call).
    """

    name = "fake-model"
    uses_cache = True

    def __init__(self, model: str = "fake-v1") -> None:
        self.model = model
        self.calls: list[list[str]] = []

    def embed(self, texts: list[str]) -> list[list[float]]:
        self.calls.append(list(texts))
        return [[float(len(text)), float(sum(ord(char) for char in text) % 97)] for text in texts]

    def similarity(self, left: str, right: str) -> float:
        return 1.0 if left == right else 0.0


def _db(tmp_path: Path) -> Path:
    db = tmp_path / "db" / "agi-maestro.db"
    initialize(db)
    return db


# --- the text ---------------------------------------------------------------------------------------------------


def test_normalization_lowercases_and_strips_punctuation() -> None:
    assert normalize_text("  Subprocess.run(cmd, shell=True)!  ") == "subprocess run cmd shell true"
    assert normalize_text("") == ""


def test_word_shingles_are_three_words_and_char_shingles_five_characters() -> None:
    assert word_shingles("a b c d") == {"a b c", "b c d"}
    assert word_shingles("a b") == {"a b"}
    assert word_shingles("") == set()
    assert char_shingles("abcdef") == {"abcde", "bcdef"}
    assert char_shingles("abc") == {"abc"}
    assert char_shingles("") == set()


def test_the_shingle_set_is_the_same_in_every_process() -> None:
    # BLAKE2b, never `hash()`, whose seed changes per process: the same text has the same set in every run.
    assert shingle_set("subprocess run cmd shell true") == shingle_set("subprocess run cmd shell true")
    assert shingle_set("a") != shingle_set("b")


def test_jaccard_is_symmetric_and_bounded() -> None:
    assert jaccard(set(), set()) == 1.0
    assert jaccard({1}, set()) == 0.0
    assert jaccard({1, 2}, {2, 3}) == pytest.approx(1 / 3)
    assert jaccard({1, 2}, {2, 1}) == 1.0


def test_the_deterministic_provider_embeds_and_compares() -> None:
    provider = DeterministicShingleProvider()
    assert provider.name == "deterministic"
    assert provider.model == "shingles-v1"
    assert provider.uses_cache is False
    vectors = provider.embed(["subprocess run cmd shell true", "subprocess run cmd shell true"])
    assert vectors[0] == vectors[1] and vectors[0]
    assert provider.similarity("a b c", "a b c") == 1.0
    assert provider.similarity("a b c", "x y z") < MERGE_THRESHOLD


def test_the_text_is_the_title_the_check_the_file_and_the_snippet(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    text = finding_text(_finding(), repo)
    assert text.startswith("Command injection through shell=True in run() | SEC-INJECTION | src/app.py\n")
    assert "subprocess.run(cmd, shell=True)" in text
    # A secret finding has no snippet: its evidence is the secret itself.
    assert finding_text(_finding(check_id="SEC-SECRETS"), repo) == (
        "Command injection through shell=True in run() | SEC-SECRETS | src/app.py"
    )


def test_the_snippet_is_the_findings_own_lines_with_two_of_context(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    snippet = finding_snippet(_finding(), repo)
    assert snippet.splitlines() == [
        "",
        "def run(cmd):",
        "    # The command comes from the request body.",
        "    subprocess.run(cmd, shell=True)",
        "",
        "def load(path):",
    ]


def test_the_snippet_is_never_more_than_twenty_lines(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / "src" / "long.py").write_text(
        "\n".join(f"line {number}" for number in range(1, 61)) + "\n", encoding="utf-8"
    )
    snippet = finding_snippet(_finding(file_path="src/long.py", line_start=10, line_end=40), repo)
    assert len(snippet.splitlines()) == 20
    assert snippet.splitlines()[0] == "line 8"
    assert snippet.splitlines()[-1] == "line 27"


def test_no_snippet_for_a_secret_finding_or_a_forbidden_path(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    (repo / ".env").write_text("API_KEY=sk_live_4eC39HqLyjWDarjtT1zdp7dc\n", encoding="utf-8")
    assert finding_snippet(_finding(check_id="SEC-SECRETS"), repo) == ""
    assert finding_snippet(_finding(file_path=".env", line_start=1, line_end=1), repo) == ""
    # No repository, no location and a missing file all give no snippet, never a whole file.
    assert finding_snippet(_finding(), None) == ""
    assert finding_snippet(_finding(line_start=None, line_end=None), repo) == ""
    assert finding_snippet(_finding(file_path="src/missing.py"), repo) == ""


def test_the_snippet_is_redacted(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    snippet = finding_snippet(
        _finding(file_path=WORKFLOW_PATH, line_start=12, line_end=12), repo
    )
    assert "TOKEN: <REDACTED>" in snippet


# --- the calibration --------------------------------------------------------------------------------------------


def test_the_phase_five_pairs_score_at_or_above_the_threshold(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    provider = DeterministicShingleProvider()
    for left, right in PHASE_FIVE_PAIRS:
        score = provider.similarity(finding_text(left, repo), finding_text(right, repo))
        assert score >= MERGE_THRESHOLD, (left["title"], right["title"], score)


def test_the_labelled_pairs_score_below_the_threshold(tmp_path: Path) -> None:
    repo = _repo(tmp_path)
    provider = DeterministicShingleProvider()
    for left, right in LABELLED_PAIRS:
        score = provider.similarity(finding_text(left, repo), finding_text(right, repo))
        assert score < MERGE_THRESHOLD, (left["title"], right["title"], score)


def test_the_threshold_keeps_a_margin_on_both_sides(tmp_path: Path) -> None:
    """The calibration the ADR asks for: the threshold sits between the two sets, it is not guessed."""
    repo = _repo(tmp_path)
    provider = DeterministicShingleProvider()
    merging = [
        provider.similarity(finding_text(left, repo), finding_text(right, repo))
        for left, right in PHASE_FIVE_PAIRS
    ]
    distinct = [
        provider.similarity(finding_text(left, repo), finding_text(right, repo))
        for left, right in LABELLED_PAIRS
    ]
    assert max(distinct) <= MERGE_THRESHOLD - 0.05, max(distinct)
    assert min(merging) >= MERGE_THRESHOLD + 0.05, min(merging)


# --- the cache --------------------------------------------------------------------------------------------------


def test_the_cache_is_hit_and_a_model_change_misses(tmp_path: Path) -> None:
    db = _db(tmp_path)
    provider = FakeModelProvider("fake-v1")
    with connect(db) as conn:
        first = similarity.embed_with_cache(conn, provider, ["alpha", "beta"])
        conn.commit()
        assert provider.calls == [["alpha", "beta"]]
        second = similarity.embed_with_cache(conn, provider, ["alpha", "beta"])
        assert second == first
        assert provider.calls == [["alpha", "beta"]]  # the cache answered: no second embed
        # A model change is a different key, so the cache misses and the provider is asked again.
        other = FakeModelProvider("fake-v2")
        third = similarity.embed_with_cache(conn, other, ["alpha", "beta"])
        assert third == first
        assert other.calls == [["alpha", "beta"]]
        conn.commit()
        rows = conn.execute(
            "SELECT provider, model, text_hash, vector_json, dimensions FROM embedding_cache"
        ).fetchall()
    assert len(rows) == 4
    assert {str(row["model"]) for row in rows} == {"fake-v1", "fake-v2"}
    assert all(int(row["dimensions"]) == 2 for row in rows)
    # The cache stores the vector, never the text: only the text's sha256 names the row.
    stored = "\n".join(str(row["vector_json"]) for row in rows)
    assert "alpha" not in stored and "beta" not in stored
    assert all(len(str(row["text_hash"])) == 64 for row in rows)


def test_the_deterministic_provider_skips_the_cache(tmp_path: Path) -> None:
    db = _db(tmp_path)
    provider = DeterministicShingleProvider()
    with connect(db) as conn:
        vectors = similarity.embed_with_cache(conn, provider, ["alpha", "beta"])
        conn.commit()
        assert len(vectors) == 2 and all(vectors)
        assert conn.execute("SELECT COUNT(*) FROM embedding_cache").fetchone()[0] == 0


def test_the_choice_selects_the_provider() -> None:
    from agi_maestro import local_models

    # No runtime on this machine: the local answer falls back to the deterministic method with the reason.
    absent = local_models.RuntimeStatus(False, reason=local_models.RUNTIME_MISSING_REASON)
    provider, notice = similarity.provider_for_choice("local", runtime=absent)
    assert provider.name == "deterministic"
    assert notice == local_models.RUNTIME_MISSING_REASON
    provider, notice = similarity.provider_for_choice("deterministic")
    assert provider.name == "deterministic" and notice == ""
    provider, notice = similarity.provider_for_choice(None)
    assert provider.name == "deterministic" and notice == ""
