import tomllib
from pathlib import Path

CONFIG_PATH = Path("/etc/harbor/harbor.toml")

SCHEMA = {
    "database_url": {"type": "str", "required": True},
    "berth_count": {"type": "int", "required": True},
    "currency": {"type": "str", "required": False, "default": "EUR"},
}


def load(path: Path | None = None) -> dict:
    raw = tomllib.loads((path or CONFIG_PATH).read_text(encoding="utf-8"))
    # The 2024 deployments still write `db_url`; the alias is documented in the README.
    raw.setdefault("database_url", raw.get("db_url"))
    config: dict = {}
    for key, rule in SCHEMA.items():
        value = raw.get(key, rule.get("default"))
        if value is None and rule.get("required"):
            raise KeyError(f"missing setting {key}")
        config[key] = value
    return config


def berth_limit(config: dict) -> int:
    """The number of berths the dashboard shows."""
    return int(config["max_berths"])
