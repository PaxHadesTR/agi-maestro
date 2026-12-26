"""The embedding provider choice: the one human answer of ADR 0016 §4.

The program asks once, in ``setup`` or with ``agimaestro embeddings set``: "For your data's safety, shall a small
local model do this?" The answer is stored in the program's own ``app_settings`` table under
``embedding_provider``, the way ``projects.runtime_exposure`` stores the runtime exposure: a value the program owns,
changed only from a human terminal, and read back with a fail-closed default.

- ``local``: the human said yes. Matching uses the local model provider when the Ollama runtime and a verified model
  are present; otherwise it uses the deterministic method and says why
  (:func:`agi_maestro.local_models.local_provider` gives the reason: no runtime, no model that fits this machine, or
  a pulled model whose digest is not the pinned one). The model the consent path pulled and verified is recorded under
  ``embedding_model`` as ``name:tag@digest``, so a later read uses it instead of choosing again.
- ``deterministic``: the human said no.
- no row: the question was never answered, so matching uses the deterministic method with a notice that
  ``agimaestro embeddings set`` can change it.

An unknown stored value reads as unanswered: a typo never turns a model on.
"""

from __future__ import annotations

import sqlite3
import time
from typing import Any

from agi_maestro import similarity

SETTING_KEY = "embedding_provider"

# The model the consent path pulled and verified, recorded as `name:tag@digest` (ADR 0016 §4). It is what
# `local_models.local_provider` uses while it stays present and verified, so a free disk that shrank after the pull
# never makes it choose a smaller model that was never pulled.
MODEL_SETTING_KEY = "embedding_model"

# What a caller shows when the question was never answered (ADR 0016 §4).
UNANSWERED_NOTICE = "agimaestro embeddings set can change it"

# The command that answers the question, named in the notice and in `status`.
SET_COMMAND = "agimaestro embeddings set"


def read_choice(conn: Any) -> str | None:
    """The stored choice, or ``None`` when the question was never answered (or the value is unknown)."""
    try:
        row = conn.execute(
            "SELECT setting_value FROM app_settings WHERE setting_key=?", (SETTING_KEY,)
        ).fetchone()
    except sqlite3.OperationalError:
        # A database migrated before the table existed: the question was never answered.
        return None
    if row is None:
        return None
    value = str(row["setting_value"] or "").strip().lower()
    return value if value in similarity.PROVIDER_CHOICES else None


def write_choice(conn: Any, choice: str) -> str:
    """Store the human's answer; an unknown value is a ``ValueError`` and writes nothing."""
    value = str(choice or "").strip().lower()
    if value not in similarity.PROVIDER_CHOICES:
        raise ValueError(
            f"the embedding provider must be one of {', '.join(similarity.PROVIDER_CHOICES)}, not {choice!r}."
        )
    conn.execute(
        """INSERT INTO app_settings(setting_key, setting_value, updated_at)
           VALUES(?, ?, datetime('now'))
           ON CONFLICT(setting_key) DO UPDATE SET
               setting_value=excluded.setting_value,
               updated_at=excluded.updated_at""",
        (SETTING_KEY, value),
    )
    return value


def read_model_ref(conn: Any) -> str | None:
    """The verified model the last successful install recorded (``name:tag@digest``), or ``None``."""
    try:
        row = conn.execute(
            "SELECT setting_value FROM app_settings WHERE setting_key=?", (MODEL_SETTING_KEY,)
        ).fetchone()
    except sqlite3.OperationalError:
        # A database migrated before the table existed: no model was recorded.
        return None
    if row is None:
        return None
    value = str(row["setting_value"] or "").strip()
    return value or None


def write_model_ref(conn: Any, ref: str) -> str:
    """Record the model whose digest was verified, so a later read uses it instead of choosing again."""
    value = str(ref or "").strip()
    if not value:
        raise ValueError("the recorded embedding model must not be empty.")
    conn.execute(
        """INSERT INTO app_settings(setting_key, setting_value, updated_at)
           VALUES(?, ?, datetime('now'))
           ON CONFLICT(setting_key) DO UPDATE SET
               setting_value=excluded.setting_value,
               updated_at=excluded.updated_at""",
        (MODEL_SETTING_KEY, value),
    )
    return value


def provider_for_conn(
    conn: Any, *, home: Any = None
) -> tuple[similarity.SimilarityProvider, str]:
    """The provider matching uses for this database, and the notice the caller shows (ADR 0016 §4).

    The connection is handed to the provider's factory, so a cached provider reads and fills ``embedding_cache``
    through the same database the choice was read from. The runtime is probed read-only: this is called by
    ``status`` and by every finalization, so it never installs, pulls or starts anything. ``home`` is the data
    directory the remote provider's key file lives in; without it the platform's default is used, and a caller that
    runs with another one (an Engine job's ``ctx.app_home``) passes it so the key is read from the right place.
    """
    return similarity.provider_for_choice(read_choice(conn), conn=conn, home=home)


# What a run's report says when the project refuses the remote provider (ADR 0021 §3).
REMOTE_REFUSED_NOTICE = "this project never sends a finding's text to a remote provider"


def project_refuses_remote(conn: Any, project_key: str | None) -> bool:
    """Whether one project's ``embeddings_remote`` refuses the remote provider (ADR 0021 §3).

    The switch fails closed: only the exact value ``allowed`` lets a finding's text leave the machine, and every other
    stored value — ``never``, a typo, an empty column — refuses it, exactly as ``project_settings._embeddings_remote``
    reads it. A project that is not registered, or a database migrated before the column existed, reads as ``allowed``:
    that is the default the ADR names, and the owner's own consent to the provider is what it stands on.
    """
    key = str(project_key or "").strip()
    if not key:
        return False
    try:
        row = conn.execute("SELECT embeddings_remote FROM projects WHERE project_key=?", (key,)).fetchone()
    except sqlite3.OperationalError:
        return False
    if row is None:
        return False
    try:
        value = str(row["embeddings_remote"] or "").strip().lower()
    except (IndexError, KeyError):
        return False
    return value != "allowed"


def provider_for_project(
    conn: Any, project_key: str | None, *, home: Any = None
) -> tuple[similarity.SimilarityProvider, str]:
    """The provider one project's run matches with, and the notice its report carries (ADR 0021 §3).

    A project set to ``never`` never sends a finding's text: it uses the local model, and the deterministic method
    when that is not available, whatever the stored choice is. Every other project uses the stored choice. ``home`` is
    the data directory the remote provider's key file lives in, exactly as :func:`provider_for_conn` takes it: a
    caller that runs with a data directory of its own (an Engine job's ``ctx.app_home``) passes it, so the key is read
    from the right place instead of the platform's default one.
    """
    choice = read_choice(conn)
    if choice == similarity.PROVIDER_REMOTE and project_refuses_remote(conn, project_key):
        provider, notice = similarity.provider_for_choice(similarity.PROVIDER_LOCAL, conn=conn, home=home)
        return provider, notice or REMOTE_REFUSED_NOTICE
    return similarity.provider_for_choice(choice, conn=conn, home=home)


def choice_document(conn: Any) -> dict[str, Any]:
    """The choice as ``status``, ``agimaestro embeddings show`` and the API report it (ADR 0016 §4, ADR 0021 §2).

    ``choice`` is what the human answered, or ``deterministic`` when they never did; ``answered`` says which.
    ``provider`` and ``model`` are what matching actually uses, ``notice`` is the sentence the caller shows, and
    ``reason`` is why a ``local`` or a ``remote`` answer fell back (empty when it did not). ``remote`` is the
    configured provider's record — its name, preset, address, model and daily limit, the requests it made today and
    whether it is interchangeable with the local model — and it never carries the key (ADR 0021 §2).
    """
    choice = read_choice(conn)
    provider, notice = similarity.provider_for_choice(choice, conn=conn)
    answered = choice is not None
    fell_back = answered and choice in (similarity.PROVIDER_LOCAL, similarity.PROVIDER_REMOTE) and (
        provider.name != similarity.PROVIDER_OLLAMA
        if choice == similarity.PROVIDER_LOCAL
        else not provider.name.startswith(f"{similarity.PROVIDER_REMOTE}:")
    )
    return {
        "choice": choice or similarity.PROVIDER_DETERMINISTIC,
        "answered": answered,
        "provider": provider.name,
        "model": provider.model,
        "method": provider.name,
        "notice": notice or ("" if answered else UNANSWERED_NOTICE),
        "reason": notice if fell_back else "",
        "set_command": SET_COMMAND,
        "remote": remote_document(conn),
    }


# How long a screen that asks every few seconds is answered without asking the local runtime again.
RECENT_SECONDS = 60.0
_RECENT: dict[tuple[str, str], tuple[float, dict[str, Any]]] = {}


def recent_choice_document(conn: Any, scope: str) -> dict[str, Any]:
    """:func:`choice_document` for the status, which an open screen reads every few seconds.

    Whether the local model can be used is two calls to Ollama, and a runtime that does not answer costs seconds: that
    answer stands for a minute. ``scope`` is the database, and a changed choice or model is asked at once.
    """
    if read_choice(conn) != similarity.PROVIDER_LOCAL:
        return choice_document(conn)
    key = (scope, str(read_model_ref(conn) or ""))
    known = _RECENT.get(key)
    now = time.monotonic()
    if known is not None and now - known[0] < RECENT_SECONDS:
        return dict(known[1])
    document = choice_document(conn)
    _RECENT[key] = (now, document)
    return dict(document)


def remote_document(conn: Any) -> dict[str, Any]:
    """The configured remote provider as every answer carries it, and never its key (ADR 0021 §2).

    ``configured`` says whether the owner added one; ``key_present`` whether its key file is there; ``requests_today``
    and ``limit_reached`` are the daily limit's own count (ADR 0021 §5); ``interchangeable`` is the recorded
    measurement against the local model, never an assumption (ADR 0021 §4). The key itself is never part of it.
    """
    from agi_maestro import paths, remote_embeddings

    record = remote_embeddings.read_record()
    if record is None:
        return {
            "configured": False,
            "name": "",
            "preset": "",
            "base_url": "",
            "model": "",
            "daily_limit": 0,
            "key_present": False,
            "requests_today": 0,
            "limit_reached": False,
            "interchangeable": False,
            "presets": list(remote_embeddings.PRESETS),
        }
    home = paths.app_home()
    requests = remote_embeddings.requests_today(conn, record.name)
    return {
        **record.document(),
        "configured": True,
        "key_present": remote_embeddings.key_present(home, record.name),
        "requests_today": requests,
        "limit_reached": requests >= int(record.daily_limit),
        "interchangeable": remote_embeddings.recorded_interchangeable(conn, record),
        "presets": list(remote_embeddings.PRESETS),
    }
