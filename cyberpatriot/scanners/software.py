"""Read-only installed application and startup inventory."""

from cyberpatriot.findings import ScanResult
from cyberpatriot.platform_detect import PlatformInfo
from .base import hostname, observation, run_command


def scan(platform: PlatformInfo) -> ScanResult:
    result = ScanResult("software", hostname(), platform.display_name)
    if platform.system == "Linux":
        for command in (["dpkg-query", "-W", "-f=${Package}\\t${Version}\\n"],
                         ["rpm", "-qa"]):
            rc, out, err = run_command(command)
            if rc == 0:
                result.findings.append(observation(
                    "SW-LINUX-001", "Installed package inventory",
                    "The native package database was queried.",
                    {"packages": out[:16000]},
                    "Compare packages and versions with approved software and vendor updates.",
                ))
                break
    else:
        code = """
$uninstall = 'HKLM:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall','HKLM:\\Software\\WOW6432Node\\Microsoft\\Windows\\CurrentVersion\\Uninstall','HKCU:\\Software\\Microsoft\\Windows\\CurrentVersion\\Uninstall'
$apps = foreach ($path in $uninstall) {
  if (Test-Path $path) { Get-ItemProperty $path | Where-Object DisplayName | Select-Object DisplayName,DisplayVersion,Publisher,InstallDate }
}
$startup = Get-CimInstance Win32_StartupCommand | Select-Object Name,Command,Location,User
ConvertTo-Json -InputObject @{applications=$apps; startup=$startup} -Depth 5
"""
        rc, out, err = run_command(["powershell.exe", "-NoProfile", "-Command", code])
        if rc == 0:
            result.findings.append(observation(
                "SW-WIN-001", "Windows application and startup inventory",
                "Installed application registry locations and startup commands were inspected.",
                {"data": out.strip()}, "Verify applications and startup entries against the competition baseline.",
            ))
        else:
            result.errors.append(err or "PowerShell software inspection was unavailable")
    return result
