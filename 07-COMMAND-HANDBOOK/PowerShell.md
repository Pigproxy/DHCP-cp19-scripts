# PowerShell Handbook

Use `-NoProfile` for repeatable inspection. Read-only examples:

```powershell
Get-ComputerInfo
Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True"
Get-LocalGroupMember -Group Administrators
Get-NetFirewallProfile
Get-NetFirewallRule -Enabled True
Get-CimInstance Win32_Service
Get-CimInstance Win32_StartupCommand
Get-NetIPAddress
Get-DnsClientServerAddress
Get-NetRoute
Get-Acl C:\Windows
Get-HotFix
```

PowerShell policy may block scripts. Do not bypass execution policy on an
authorized image merely to run the audit. The script can be invoked with
`powershell.exe -NoProfile -ExecutionPolicy Bypass -File ...`, but only where
the team owner permits it.
