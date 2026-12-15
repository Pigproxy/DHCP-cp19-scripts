"""Minimal, relevant evidence collection helpers."""

from __future__ import annotations

import json
from pathlib import Path
from typing import Iterable


def sanitize_evidence(value: object) -> object:
    """Remove likely secret fields and redact values recursively."""
    if isinstance(value, dict):
        blocked = {"password", "passwd", "hash", "token", "secret", "private_key"}
        return {
            str(key): "[REDACTED]" if str(key).lower() in blocked
            else sanitize_evidence(item)
            for key, item in value.items()
        }
    if isinstance(value, list):
        return [sanitize_evidence(item) for item in value]
    return value


def write_evidence(path: str | Path, name: str, data: Iterable[object] | object) -> Path:
    destination = Path(path)
    destination.mkdir(parents=True, exist_ok=True)
    file_path = destination / f"{name}.json"
    file_path.write_text(json.dumps(sanitize_evidence(data), indent=2), encoding="utf-8")
    return file_path
