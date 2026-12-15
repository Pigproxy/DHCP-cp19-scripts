"""Centralized logging configuration."""

from __future__ import annotations

import logging
from pathlib import Path


def configure_logging(output_directory: str = "10-REPORTS") -> logging.Logger:
    directory = Path(output_directory)
    directory.mkdir(parents=True, exist_ok=True)
    logger = logging.getLogger("cyberpatriot")
    logger.setLevel(logging.INFO)
    logger.propagate = False
    if not logger.handlers:
        handler = logging.FileHandler(directory / "cyberpatriot.log", encoding="utf-8")
        handler.setFormatter(logging.Formatter("%(asctime)s %(levelname)s %(message)s"))
        logger.addHandler(handler)
    return logger
