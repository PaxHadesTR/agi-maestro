"""ADR 0017 §6 gate: the two criteria no other test names directly.

- A `goto` with an absolute URL (or another scheme) is refused in a declared UI flow.
- An implicit `.env` next to the compose file is never read: no value of it reaches the plan.
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / "src"))

from agi_maestro.benchmarks.declarations import load_user_benchmarks  # noqa: E402
from agi_maestro.runtime_context.compose import load_compose  # noqa: E402


@pytest.mark.parametrize(
    "target",
    ["https://evil.example/collect", "http://app:8080/", "//evil.example/x", "javascript:alert(1)", "file:///etc/passwd"],
)
def test_a_flow_goto_with_an_absolute_url_or_another_scheme_is_refused(target: str) -> None:
    config = {
        "ui_flows": [
            {"project": "gate", "name": "checkout", "start": "/", "steps": [{"goto": target}]},
        ]
    }

    source = load_user_benchmarks(config)

    assert source.ui_flows == []
    assert len(source.refused) == 1
    assert "checkout" in str(source.refused[0])


def test_a_relative_goto_is_accepted() -> None:
    config = {"ui_flows": [{"project": "gate", "name": "checkout", "start": "/", "steps": [{"goto": "/cart"}]}]}

    source = load_user_benchmarks(config)

    assert [flow.name for flow in source.ui_flows] == ["checkout"]


def test_an_implicit_env_file_is_never_read(tmp_path: Path) -> None:
    repo = tmp_path / "repo"
    repo.mkdir()
    (repo / ".env").write_bytes(b"IMAGE=evil:latest\nAPP_SECRET_FLAG=from-dot-env\nPORT=9999\n")
    (repo / "docker-compose.yml").write_bytes(
        b"services:\n"
        b"  web:\n"
        b"    image: python:3.12-slim\n"
        b"    command: [\"python\", \"-m\", \"http.server\", \"8080\"]\n"
        b"    environment:\n"
        b"      MODE: production\n"
        b"    expose: [\"8080\"]\n"
    )

    plan = load_compose(repo, "docker-compose.yml", service="web")

    service = plan.services[0]
    assert service.image == "python:3.12-slim"
    assert service.environment == {"MODE": "production"}
    assert plan.port == 8080
    assert "from-dot-env" not in repr(plan)
