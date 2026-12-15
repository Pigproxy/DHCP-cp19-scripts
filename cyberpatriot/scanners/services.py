"""Read-only service inventory."""

from cyberpatriot.findings import ScanResult
from cyberpatriot.platform_detect import PlatformInfo
from .base import hostname, observation, run_command


def scan(platform: PlatformInfo) -> ScanResult:
    result = ScanResult("services", hostname(), platform.display_name)
    if platform.system == "Linux":
        rc, out, err = run_command(["systemctl", "list-units", "--type=service", "--all", "--no-pager"])
        if rc == 0:
            result.findings.append(observation(
                "SVC-LINUX-001", "Running and installed system services",
                "systemctl listed service units and states.",
                {"systemctl_output": out[:12000]}, "Review failed, enabled, and unusual services.",
            ))
        else:
            rc, out, err = run_command(["service", "--status-all"])
            if rc == 0:
                result.findings.append(observation(
                    "SVC-LINUX-002", "Service status inventory",
                    "The service utility listed available service states.",
                    {"service_output": out[:12000]},
                ))
            else:
                result.errors.append(err or "No supported service inspection command was available")
    else:
        code = "Get-CimInstance Win32_Service | Select-Object Name,DisplayName,State,StartMode,PathName,Description | ConvertTo-Json -Depth 4"
        rc, out, err = run_command(["powershell.exe", "-NoProfile", "-Command", code])
        if rc == 0:
            result.findings.append(observation(
                "SVC-WIN-001", "Windows service inventory",
                "PowerShell returned service state, startup mode, executable, and description.",
                {"data": out.strip()}, "Review automatic and unusual services; do not stop services until impact is verified.",
            ))
        else:
            result.errors.append(err or "PowerShell service inspection was unavailable")
    return result
