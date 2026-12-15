# Compatibility

Automated unit tests run on the development host and mock system information.
They do not change accounts, services, firewall state, packages, permissions,
or configuration.

## VM validation matrix

| Platform | Required validation |
|---|---|
| Windows 10 | PowerShell 5.1+, local user, firewall, service, and network checks |
| Windows 11 | PowerShell 5.1+ and CIM/NetFirewall checks |
| Windows Server 2019 | Server audit; local and domain-optional checks |
| Windows Server 2022 | Server audit; no assumption of AD tools |
| Ubuntu | systemctl, UFW/nftables, `/etc` metadata, ss, dpkg |
| Debian | systemctl, nftables/iptables, dpkg |
| Linux Mint | systemctl, UFW, dpkg |

Use an isolated VM snapshot and the team-approved test account.
