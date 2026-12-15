"""Read-only platform security configuration indicators."""

from pathlib import Path

from cyberpatriot.findings import ScanResult
from cyberpatriot.platform_detect import PlatformInfo
from .base import hostname, observation, run_command


def scan(platform: PlatformInfo) -> ScanResult:
    result = ScanResult("configuration", hostname(), platform.display_name)
    if platform.system == "Linux":
        ssh_path = Path("/etc/ssh/sshd_config")
        ssh_lines = []
        if ssh_path.exists():
            try:
                ssh_lines = [line.strip() for line in ssh_path.read_text(encoding="utf-8", errors="replace").splitlines()
                             if line.strip() and not line.lstrip().startswith("#")]
            except OSError as exc:
                result.errors.append(str(exc))
        result.findings.append(observation(
            "CFG-LINUX-001", "Active SSH configuration directives",
            "Only active (non-comment) sshd_config directives were collected; include files are not expanded.",
            {"directives": ssh_lines[:300]},
            "Verify PermitRootLogin, PasswordAuthentication, X11Forwarding, PubkeyAuthentication, and Port against requirements.",
        ))
        for path, title, identifier in (
            ("/etc/login.defs", "Password and account login policy indicators", "CFG-LINUX-002"),
            ("/etc/sysctl.conf", "Kernel security parameter configuration", "CFG-LINUX-003"),
        ):
            file = Path(path)
            if file.exists():
                try:
                    lines = [line.strip() for line in file.read_text(encoding="utf-8", errors="replace").splitlines()
                             if line.strip() and not line.lstrip().startswith("#")]
                    result.findings.append(observation(identifier, title,
                                                       f"{path} was inspected.",
                                                       {"active_lines": lines[:300]}))
                except OSError as exc:
                    result.errors.append(f"{path}: {exc}")
        rc, out, err = run_command(["sh", "-c", "apt-get -s upgrade 2>/dev/null | sed -n '1,80p'"])
        if rc == 0 and out:
            result.findings.append(observation(
                "CFG-LINUX-004", "Available package updates",
                "A simulated apt upgrade was requested; no packages were changed.",
                {"apt_simulation": out[:12000]},
                "Review pending security updates and approved maintenance windows.",
            ))
    else:
        code = r"""
$policy = & net accounts 2>&1
$remote = Get-ItemProperty -Path 'HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server' -ErrorAction SilentlyContinue |
  Select-Object fDenyTSConnections
$uac = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System' -ErrorAction SilentlyContinue |
  Select-Object EnableLUA,ConsentPromptBehaviorAdmin,FilterAdministratorToken
$updates = Get-ItemProperty -Path 'HKLM:\SOFTWARE\Policies\Microsoft\Windows\WindowsUpdate\AU' -ErrorAction SilentlyContinue |
  Select-Object NoAutoUpdate,AUOptions
ConvertTo-Json -InputObject @{passwordPolicy=$policy;remoteDesktop=$remote;uac=$uac;updatePolicy=$updates} -Depth 4
"""
        rc, out, err = run_command(["powershell.exe", "-NoProfile", "-Command", code])
        if rc == 0:
            result.findings.append(observation(
                "CFG-WIN-001", "Windows security configuration indicators",
                "Password policy, remote access, UAC, and update-policy indicators were inspected.",
                {"data": out.strip()},
                "Compare values with the supplied README and approved Windows baseline.",
            ))
        else:
            result.errors.append(err or "PowerShell configuration inspection was unavailable")
    return result
