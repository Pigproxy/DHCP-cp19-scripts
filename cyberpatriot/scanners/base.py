"""Common scanner utilities."""

from __future__ import annotations

import socket
import subprocess
from typing import Iterable

from cyberpatriot.platform_detect import PlatformInfo
from cyberpatriot.findings import Finding, Severity


def run_command(command: list[str], timeout: int = 15) -> tuple[int, str, str]:
    try:
        completed = subprocess.run(command, capture_output=True, text=True, timeout=timeout, check=False)
        return completed.returncode, completed.stdout, completed.stderr
    except FileNotFoundError as exc:
        return 127, "", str(exc)
    except subprocess.TimeoutExpired:
        return 124, "", "Command timed out"
    except OSError as exc:
        return 1, "", str(exc)


def hostname() -> str:
    try:
        return socket.gethostname()
    except OSError:
        return "unknown"


def observation(identifier: str, title: str, description: str,
                evidence: dict | None = None, recommendation: str = "",
                severity: Severity = Severity.INFORMATIONAL) -> Finding:
    return Finding(identifier, title, severity, description,
                   evidence or {}, recommendation, "verified")
