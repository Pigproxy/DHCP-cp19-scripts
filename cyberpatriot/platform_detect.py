"""Cross-platform operating system detection."""

from __future__ import annotations

import platform
import shutil
from dataclasses import dataclass


@dataclass(frozen=True)
class PlatformInfo:
    system: str
    release: str
    version: str
    machine: str
    distribution: str = ""

    @property
    def display_name(self) -> str:
        return f"{self.distribution or self.system} {self.release}".strip()


def detect_platform() -> PlatformInfo:
    system = platform.system() or "Unknown"
    distribution = ""
    if system == "Linux":
        for path in ("/etc/os-release", "/usr/lib/os-release"):
            try:
                values = {}
                for line in open(path, "r", encoding="utf-8"):
                    if "=" in line:
                        key, value = line.rstrip().split("=", 1)
                        values[key] = value.strip().strip('"')
                if "PRETTY_NAME" in values:
                    distribution = values["PRETTY_NAME"]
                    break
            except OSError:
                continue
    return PlatformInfo(system, platform.release(), platform.version(), platform.machine(), distribution)


def is_admin() -> bool:
    import os
    if os.name == "nt":
        try:
            import ctypes
            return bool(ctypes.windll.shell32.IsUserAnAdmin())
        except (AttributeError, OSError):
            return False
    return hasattr(os, "geteuid") and os.geteuid() == 0
