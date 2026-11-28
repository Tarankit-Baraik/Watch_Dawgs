"""Local configuration: load `.env` into the environment for live entry points (CLI, uvicorn, Alembic)."""

import os
from pathlib import Path


def load_dotenv(path: str | Path = ".env") -> list[str]:
    """Set KEY=VALUE lines from `path` that are not already in the environment. Returns the keys set.

    Blank values are skipped, so `GEMINI_API_KEY=` means "not configured". Never called by tests.
    """
    p = Path(path)
    if not p.is_file():
        return []
    loaded = []
    for raw in p.read_text(encoding="utf-8-sig").splitlines():
        line = raw.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, value = (part.strip() for part in line.split("=", 1))
        if len(value) >= 2 and value[0] == value[-1] and value[0] in "'\"":
            value = value[1:-1]
        if key and value and key not in os.environ:
            os.environ[key] = value
            loaded.append(key)
    return loaded
