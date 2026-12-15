"""Read-only local user and account inspection."""

from __future__ import annotations

import os
import pwd
from pathlib import Path

from cyberpatriot.findings import Finding, Severity, ScanResult
from cyberpatriot.platform_detect import PlatformInfo
from .base import hostname, observation, run_command


def scan(platform: PlatformInfo) -> ScanResult:
    result = ScanResult("users", hostname(), platform.display_name)
    if platform.system == "Linux":
        try:
            entries = []
            for account in pwd.getpwall():
                if account.pw_uid >= 1000 or account.pw_uid == 0:
                    entries.append({
                        "name": account.pw_name,
                        "uid": account.pw_uid,
                        "gid": account.pw_gid,
                        "home": account.pw_dir,
                        "shell": account.pw_shell,
                    })
            result.findings.append(observation(
                "USR-LINUX-001", "Local interactive account inventory",
                "Local users and service-style accounts with UID 0 or UID >= 1000 were enumerated.",
                {"accounts": entries}, "Review names, shells, home directories, and sudo membership.",
                Severity.INFORMATIONAL,
            ))
            if os.access("/etc/group", os.R_OK):
                sudo_text = Path("/etc/group").read_text(encoding="utf-8", errors="replace")
                result.findings.append(observation(
                    "USR-LINUX-002", "Privileged group membership metadata",
                    "The /etc/group file was inspected for administrative membership.",
                    {"groups": [line for line in sudo_text.splitlines()
                                if line.startswith(("sudo:", "wheel:", "adm:"))]},
                    "Confirm every privileged-group member is expected.",
                    Severity.INFORMATIONAL,
                ))
        except (OSError, KeyError) as exc:
            result.errors.append(f"User enumeration failed: {exc}")
    else:
        code = r"""
$users = Get-CimInstance Win32_UserAccount -Filter 'LocalAccount=True' |
  Select-Object Name,Disabled,Lockout,PasswordRequired,PasswordChangeable,Status,SID
$admins = Get-CimInstance Win32_Group -Filter "Name='Administrators'" |
  ForEach-Object { $_.Name }
ConvertTo-Json -InputObject @{users=$users; administrators=$admins} -Depth 4
"""
        rc, out, err = run_command(["powershell.exe", "-NoProfile", "-Command", code])
        if rc == 0:
            result.findings.append(observation(
                "USR-WIN-001", "Windows local account inventory",
                "PowerShell returned local account metadata without changing account state.",
                {"data": out.strip()}, "Review disabled, locked, and privileged accounts.",
                Severity.INFORMATIONAL,
            ))
        else:
            result.errors.append(err or "PowerShell user inspection was unavailable")
    return result
