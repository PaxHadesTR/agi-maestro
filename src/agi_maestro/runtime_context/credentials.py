"""The credential rules a runtime context applies (ADR 0017 §1, ADR 0016 §3).

A credential is refused, never rewritten: a declaration that names one is refused with the reason, and the value
that passes is stored unchanged. Two checks make the rule:

- :func:`credential_name_reason` refuses a *name* that says it holds a secret: ``PASSWORD``, ``PASSWD``, ``SECRET``,
  ``TOKEN``, ``API_KEY``, ``APIKEY``, ``PRIVATE_KEY``, ``CREDENTIAL``/``CREDENTIALS``, any name that holds
  ``PASSWORD``, ``PASSWD`` or ``SECRET`` anywhere (``PGPASSWORD``), any name that ends with ``PWD`` or ``PASS``
  (``MYSQL_PWD``, ``REDIS_PASS``), or any name ending in ``_PASSWORD``, ``_PASSWD``, ``_SECRET``, ``_TOKEN``,
  ``_KEY``, ``_APIKEY``, ``_CREDENTIAL`` or ``_CREDENTIALS``.
- :func:`agi_maestro.runtime_signals.sources.credential_reason` refuses a *value* or an argv token that looks like a
  credential: a credential-bearing flag, a ``key=value`` pair, a URL with userinfo, a header, an ``@file`` reference
  to a credentials file, or anything the program's redaction would rewrite.

The name check is deliberately blunt: an application that cannot start without a real credential does not start, and
the checks report that as the reason (ADR 0017 §1, "No secret is ever injected").
"""

from __future__ import annotations

from agi_maestro.runtime_signals.sources import credential_reason

# The names refused whatever their prefix: the whole upper-case name is one of these.
CREDENTIAL_NAMES: frozenset[str] = frozenset(
    {
        "PASSWORD",
        "PASSWD",
        "SECRET",
        "TOKEN",
        "API_KEY",
        "APIKEY",
        "PRIVATE_KEY",
        "CREDENTIAL",
        "CREDENTIALS",
    }
)

# The suffixes refused whatever their prefix: a name that ends with one of these holds a secret.
CREDENTIAL_SUFFIXES: tuple[str, ...] = (
    "_PASSWORD",
    "_PASSWD",
    "_SECRET",
    "_TOKEN",
    "_KEY",
    "_APIKEY",
    "_CREDENTIALS",
    "_CREDENTIAL",
)

# The words refused anywhere in a name: ``PGPASSWORD`` and ``MYSQL_PWD`` hold a secret without an underscore.
CREDENTIAL_WORDS: tuple[str, ...] = ("PASSWORD", "PASSWD", "SECRET")

# The words refused at the end of a name, whatever precedes them: ``MYSQL_PWD``, ``REDIS_PASS``.
CREDENTIAL_TAILS: tuple[str, ...] = ("PWD", "PASS")


def credential_name_reason(name: str) -> str | None:
    """Return a reason if ``name`` says it holds a credential, else ``None``.

    The comparison is on the upper-case form, so ``db_password``, ``DB_PASSWORD`` and ``Db_Password`` are one name.
    The rule is deliberately blunt: a name that holds ``PASSWORD``, ``PASSWD`` or ``SECRET`` anywhere, or that ends
    with ``PWD`` or ``PASS``, is refused even without an underscore (``PGPASSWORD``, ``MYSQL_PWD``, ``REDIS_PASS``).
    """
    upper = str(name or "").strip().upper()
    if not upper:
        return None
    if upper in CREDENTIAL_NAMES:
        return f"the name {name!r} holds a credential"
    for word in CREDENTIAL_WORDS:
        if word in upper:
            return f"the name {name!r} contains {word}, so it holds a credential"
    for tail in CREDENTIAL_TAILS:
        if upper.endswith(tail):
            return f"the name {name!r} ends with {tail}, so it holds a credential"
    for suffix in CREDENTIAL_SUFFIXES:
        if upper.endswith(suffix):
            return f"the name {name!r} ends with {suffix}, so it holds a credential"
    return None


__all__ = [
    "CREDENTIAL_NAMES",
    "CREDENTIAL_SUFFIXES",
    "CREDENTIAL_TAILS",
    "CREDENTIAL_WORDS",
    "credential_name_reason",
    "credential_reason",
]
