"""What one status read costs: an open screen asks every few seconds, so nothing slow is asked twice for one answer."""

from __future__ import annotations

import subprocess
from pathlib import Path
from typing import Any

import pytest

from agi_maestro import embedding_settings, recovery, similarity
from agi_maestro.db import connect, initialize


def _repository(folder: Path, text: str) -> Path:
    folder.mkdir(parents=True)
    (folder / "app.py").write_text(text, encoding="utf-8")
    for command in (["init", "-q"], ["add", "."],
                    ["-c", "user.name=t", "-c", "user.email=t@example.com", "commit", "-qm", text]):
        subprocess.run(["git", "-C", str(folder), *command], check=True, capture_output=True)
    return folder


@pytest.fixture()
def registered(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> dict[str, Any]:
    """One healthy project, and a count of the Git processes a read starts."""
    repo = _repository(tmp_path / "shop", "first")
    db = tmp_path / "database" / "agi-maestro.db"
    initialize(db)
    with connect(db) as conn:
        conn.execute(
            "INSERT INTO projects (project_key, display_name, repo_path, repo_fingerprint, antigravity_project_id) "
            "VALUES (?, ?, ?, ?, '')",
            ("shop", "Shop", str(repo), recovery.compute_repo_fingerprint(repo)),
        )
    calls: list[tuple[str, ...]] = []
    asked = recovery.git_output
    monkeypatch.setattr(recovery, "git_output",
                        lambda folder, *args, **kwargs: calls.append(args) or asked(folder, *args, **kwargs))
    monkeypatch.setattr(recovery, "_IDENTITIES", {})

    def health(**kwargs: Any) -> str:
        calls.clear()
        kwargs.setdefault("persist", False)
        found = recovery.detect_moved_repositories(db, config_root=tmp_path / "none", **kwargs)
        return str(found[0]["health_status"])

    return {"repo": repo, "calls": calls, "health": health, "db": db}


def test_a_second_read_of_a_repository_starts_no_git_process(registered: dict[str, Any]) -> None:
    assert registered["health"]() == "HEALTHY"
    assert registered["calls"]
    assert registered["health"]() == "HEALTHY"
    assert registered["calls"] == []


def test_a_repository_that_is_gone_or_replaced_is_noticed_at_once(registered: dict[str, Any], tmp_path: Path) -> None:
    registered["health"]()
    registered["repo"].rename(tmp_path / "elsewhere")
    assert registered["health"]() == "MOVED_OR_MISSING"

    other = _repository(tmp_path / "other", "a different project")
    # Moved, not copied: Git may still run its background maintenance there, and a copy trips over its lock file.
    other.rename(registered["repo"])
    assert registered["health"]() == "MOVED_OR_MISSING"  # another root commit is another repository


def test_a_read_that_changes_or_runs_something_always_asks_git(registered: dict[str, Any]) -> None:
    registered["health"]()
    registered["health"](persist=True)
    assert registered["calls"]


def test_an_old_answer_is_asked_again(registered: dict[str, Any], monkeypatch: pytest.MonkeyPatch) -> None:
    registered["health"]()
    monkeypatch.setattr(recovery, "IDENTITY_TTL_SECONDS", 0.0)
    registered["health"]()
    assert registered["calls"]


def test_the_local_runtime_is_asked_once_a_minute(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    asked: list[str] = []
    stored = {"choice": similarity.PROVIDER_LOCAL, "model": "a@1"}
    monkeypatch.setattr(embedding_settings, "_RECENT", {})
    monkeypatch.setattr(embedding_settings, "read_choice", lambda conn: stored["choice"])
    monkeypatch.setattr(embedding_settings, "read_model_ref", lambda conn: stored["model"])
    monkeypatch.setattr(embedding_settings, "choice_document",
                        lambda conn: asked.append(str(stored["model"])) or {"model": stored["model"]})

    def read(scope: str = "one.db") -> Any:
        return embedding_settings.recent_choice_document(None, scope)["model"]

    assert [read(), read()] == ["a@1", "a@1"] and asked == ["a@1"]
    stored["model"] = "b@2"  # another model is asked at once
    assert read() == "b@2" and asked == ["a@1", "b@2"]
    assert read("two.db") == "b@2" and len(asked) == 3  # and so is another database
    stored["choice"] = similarity.PROVIDER_DETERMINISTIC  # which asks nobody, so nothing is kept
    read(), read()
    assert len(asked) == 5
