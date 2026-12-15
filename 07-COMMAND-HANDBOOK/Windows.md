# Windows Command Handbook

- `systeminfo` — OS, build, hotfix, and hardware context.
- `wmic os get Caption,Version,BuildNumber` — legacy OS details (where available).
- `Get-ComputerInfo` — structured OS and system metadata.
- `net localgroup Administrators` — local administrator members.
- `Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True"` — local account metadata.
- `net accounts` — local password/lockout policy.
- `Get-NetFirewallProfile` — profile state and default actions.
- `Get-NetFirewallRule -Enabled True` — enabled rule inventory.
- `Get-CimInstance Win32_Service` — service state and executable path.
- `Get-CimInstance Win32_StartupCommand` — startup command inventory.
- `Get-ItemProperty HKLM:\...` — inspect registry policy keys where documented.
- `Get-NetIPAddress`, `Get-DnsClientServerAddress`, `Get-NetRoute` — network metadata.
- `Get-ChildItem` and `Get-Acl` — bounded file and ACL inspection.

Commands that display data are read-only. Never use `net user`, `net accounts`,
`Set-*`, `Stop-Service`, or `Remove-*` automatically; they may change state.
