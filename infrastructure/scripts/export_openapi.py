import json
from pathlib import Path

from pydantic import SecretStr

from backend.app.core.config import Settings
from backend.app.main import create_app

# Documentation generation does not connect to a database or require actual credentials.
settings = Settings(
    _env_file=None,
    database_url=SecretStr("postgresql+asyncpg://localhost/documentation"),
    broker_url=SecretStr("redis://localhost:6379/0"),
    showcase_enabled=True,
)
target = Path("docs/api/openapi.json")
target.parent.mkdir(parents=True, exist_ok=True)
target.write_text(
    json.dumps(create_app(settings).openapi(), indent=2, sort_keys=True) + "\n",
    encoding="utf-8",
    newline="\n",
)
