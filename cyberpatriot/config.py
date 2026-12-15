"""Configuration loading with conservative defaults."""

from __future__ import annotations

import json
from dataclasses import asdict, dataclass
from pathlib import Path
from typing import Any


@dataclass
class Config:
    read_only: bool = True
    allowed_scanners: tuple[str, ...] = (
        "users", "services", "firewall", "software",
        "network", "permissions", "configuration",
    )
    output_directory: str = "10-REPORTS"
    log_level: str = "INFO"

    @classmethod
    def load(cls, path: str | Path | None = None) -> "Config":
        if path is None:
            return cls()
        try:
            data = json.loads(Path(path).read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            return cls()
        allowed = data.get("allowed_scanners")
        return cls(
            read_only=bool(data.get("read_only", True)),
            allowed_scanners=tuple(allowed) if isinstance(allowed, list) else cls().allowed_scanners,
            output_directory=str(data.get("output_directory", "10-REPORTS")),
            log_level=str(data.get("log_level", "INFO")),
        )

    def to_dict(self) -> dict[str, Any]:
        return asdict(self)
