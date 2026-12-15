"""Authorized local network inspection only."""

from __future__ import annotations

import socket
import subprocess

from cyberpatriot.findings import ScanResult
from cyberpatriot.platform_detect import PlatformInfo
from .base import hostname, observation, run_command


def scan(platform: PlatformInfo) -> ScanResult:
    result = ScanResult("network", hostname(), platform.display_name)
    if platform.system == "Linux":
        checks = [
            ("NET-LINUX-001", "Network interface and address inventory", ["ip", "-brief", "address"]),
            ("NET-LINUX-002", "Routing table", ["ip", "route"]),
            ("NET-LINUX-003", "Listening TCP sockets", ["sh", "-c", "ss -ltn 2>/dev/null || netstat -ltn 2>/dev/null"]),
            ("NET-LINUX-004", "Listening UDP sockets", ["sh", "-c", "ss -lun 2>/dev/null || netstat -lun 2>/dev/null"]),
        ]
        for identifier, title, command in checks:
            rc, out, err = run_command(command)
            if rc == 0:
                result.findings.append(observation(identifier, title, f"Read-only local command: {' '.join(command)}",
                                                   {"output": out[:12000]}))
            elif err:
                result.errors.append(f"{title}: {err}")
        resolvers = []
        try:
            resolvers = open("/etc/resolv.conf", "r", encoding="utf-8").read().splitlines()
        except OSError as exc:
            result.errors.append(str(exc))
        result.findings.append(observation(
            "NET-LINUX-005", "DNS resolver and hostname metadata",
            "Local resolver configuration and hostname were inspected.",
            {"resolv_conf": resolvers, "hostname": hostname()},
        ))
    else:
        code = """
$routes = Get-NetRoute -AddressFamily IPv4,IPv6 | Select-Object DestinationPrefix,NextHop,InterfaceAlias,RouteMetric
$addresses = Get-NetIPAddress | Select-Object InterfaceAlias,AddressFamily,IPAddress,PrefixLength
$dns = Get-DnsClientServerAddress | Select-Object InterfaceAlias,AddressFamily,ServerAddresses
$ports = Get-NetTCPConnection -State Listen | Select-Object LocalAddress,LocalPort,OwningProcess
$gateway = Get-NetRoute -DestinationPrefix '0.0.0.0/0','::/0' | Select-Object NextHop,InterfaceAlias
ConvertTo-Json -InputObject @{addresses=$addresses;routes=$routes;dns=$dns;ports=$ports;gateways=$gateway} -Depth 5
"""
        rc, out, err = run_command(["powershell.exe", "-NoProfile", "-Command", code])
        if rc == 0:
            result.findings.append(observation(
                "NET-WIN-001", "Windows network configuration",
                "Local interfaces, routes, DNS servers, gateways, and TCP listeners were inspected.",
                {"data": out.strip()},
                "Verify only authorized interfaces and expected listeners are present.",
            ))
        else:
            result.errors.append(err or "PowerShell network inspection was unavailable")
    return result
