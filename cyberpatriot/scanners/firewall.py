"""Read-only firewall inspection."""

from cyberpatriot.findings import ScanResult
from cyberpatriot.platform_detect import PlatformInfo
from .base import hostname, observation, run_command


def scan(platform: PlatformInfo) -> ScanResult:
    result = ScanResult("firewall", hostname(), platform.display_name)
    if platform.system == "Linux":
        rc, out, err = run_command(["ufw", "status", "verbose"])
        if rc == 0:
            result.findings.append(observation(
                "FW-LINUX-001", "UFW firewall status",
                "UFW status and default policies were requested.",
                {"ufw_output": out.strip()},
                "Confirm the firewall is enabled and default inbound policy is appropriate.",
            ))
        else:
            rc, out, err = run_command(["sh", "-c", "if command -v nft >/dev/null; then nft list ruleset; elif command -v iptables >/dev/null; then iptables -S; fi"])
            if rc == 0 and out:
                result.findings.append(observation("FW-LINUX-002", "Host firewall rule inventory",
                    "Available nftables or iptables rules were inspected.", {"rules": out[:12000]}))
            else:
                result.errors.append(err or "No readable firewall status command was available")
    else:
        code = "Get-NetFirewallProfile | Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction | ConvertTo-Json -Depth 3"
        rc, out, err = run_command(["powershell.exe", "-NoProfile", "-Command", code])
        if rc == 0:
            result.findings.append(observation(
                "FW-WIN-001", "Windows Firewall profile status",
                "Firewall profile state and default actions were inspected.",
                {"data": out.strip()},
                "Review disabled profiles and permissive default inbound actions.",
            ))
        else:
            result.errors.append(err or "PowerShell firewall inspection was unavailable")
    return result
