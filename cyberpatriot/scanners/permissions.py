"""Read-only system permission and ownership inspection."""

from __future__ import annotations

import os
import stat
from pathlib import Path

from cyberpatriot.findings import ScanResult
from cyberpatriot.platform_detect import PlatformInfo
from .base import hostname, observation, run_command


def scan(platform: PlatformInfo) -> ScanResult:
    result = ScanResult("permissions", hostname(), platform.display_name)
    if platform.system == "Linux":
        targets = [
            "/etc/passwd", "/etc/group", "/etc/shadow", "/etc/sudoers",
            "/etc/ssh/sshd_config", "/boot", "/tmp",
        ]
        records = []
        for target in targets:
            path = Path(target)
            if not path.exists():
                records.append({"path": target, "status": "not_found"})
                continue
            try:
                info = path.stat()
                mode = stat.filemode(info.st_mode)
                records.append({
                    "path": target,
                    "mode": mode,
                    "mode_octal": oct(stat.S_IMODE(info.st_mode)),
                    "uid": info.st_uid,
                    "gid": info.st_gid,
                })
            except OSError as exc:
                records.append({"path": target, "error": str(exc)})
        result.findings.append(observation(
            "PERM-LINUX-001", "Important file and directory permissions",
            "Permission and ownership metadata was read for a bounded set of sensitive paths.",
            {"paths": records},
            "Review world-writable paths and unexpected shadow/sudo/SSH ownership or modes.",
        ))
    else:
        code = r"""
$paths = @("$env:SystemRoot","$env:SystemRoot\System32","$env:ProgramData")
$items = foreach ($path in $paths) {
  if (Test-Path $path) {
    $acl = Get-Acl -LiteralPath $path
    [PSCustomObject]@{path=$path; owner=$acl.Owner; sddl=$acl.Sddl}
  }
}
$items | ConvertTo-Json -Depth 4
"""
        rc, out, err = run_command(["powershell.exe", "-NoProfile", "-Command", code])
        if rc == 0:
            result.findings.append(observation(
                "PERM-WIN-001", "Windows system path ACL summary",
                "Owner and security descriptor metadata was requested for important system paths.",
                {"data": out.strip()},
                "Review unexpected owners or permissive security descriptors.",
            ))
        else:
            result.errors.append(err or "PowerShell permission inspection was unavailable")
    return result
