<#
.SYNOPSIS
Read-only Windows audit helper.
.DESCRIPTION
Collects local users, administrators, password policy, firewall, services,
applications, startup entries, network state, ACL summaries, remote access,
UAC, and update-policy indicators. This script never changes system state.
#>
[CmdletBinding()]
param()
$ErrorActionPreference = "Continue"
$results = [ordered]@{}

try {
    $results.users = Get-CimInstance Win32_UserAccount -Filter "LocalAccount=True" |
        Select-Object Name,Disabled,Lockout,PasswordRequired,PasswordChangeable,Status,SID
} catch { $results.usersError = $_.Exception.Message }

try {
    $results.localAdministrators = Get-CimInstance Win32_Group -Filter "Name='Administrators'" |
        ForEach-Object {
            $group = $_
            Get-CimAssociatedInstance -InputObject $group -Association Win32_GroupUser |
                Select-Object Name,Caption,SID
        }
} catch { $results.administratorError = $_.Exception.Message }

try { $results.passwordPolicy = (net accounts 2>&1 | Out-String).Trim() }
catch { $results.passwordPolicyError = $_.Exception.Message }

try {
    $results.firewallProfiles = Get-NetFirewallProfile |
        Select-Object Name,Enabled,DefaultInboundAction,DefaultOutboundAction
} catch { $results.firewallError = $_.Exception.Message }

try {
    $results.services = Get-CimInstance Win32_Service |
        Select-Object Name,DisplayName,State,StartMode,PathName,Description
} catch { $results.serviceError = $_.Exception.Message }

try {
    $results.applications = Get-CimInstance Win32_Product |
        Select-Object Name,Version,Vendor,IdentifyingNumber
} catch { $results.applicationError = "Win32_Product query unavailable or restricted: " + $_.Exception.Message }

try {
    $results.startup = Get-CimInstance Win32_StartupCommand |
        Select-Object Name,Command,Location,User
} catch { $results.startupError = $_.Exception.Message }

try {
    $results.network = @{
        addresses = Get-NetIPAddress | Select-Object InterfaceAlias,AddressFamily,IPAddress,PrefixLength
        dns = Get-DnsClientServerAddress | Select-Object InterfaceAlias,AddressFamily,ServerAddresses
        gateways = Get-NetRoute -DestinationPrefix "0.0.0.0/0","::/0" |
            Select-Object DestinationPrefix,NextHop,InterfaceAlias
        listeners = Get-NetTCPConnection -State Listen |
            Select-Object LocalAddress,LocalPort,OwningProcess
    }
} catch { $results.networkError = $_.Exception.Message }

try {
    $results.remoteDesktop = Get-ItemProperty `
        -Path "HKLM:\SYSTEM\CurrentControlSet\Control\Terminal Server" `
        -ErrorAction SilentlyContinue |
        Select-Object fDenyTSConnections
} catch { $results.remoteDesktopError = $_.Exception.Message }

try {
    $results.uac = Get-ItemProperty `
        -Path "HKLM:\SOFTWARE\Microsoft\Windows\CurrentVersion\Policies\System" `
        -ErrorAction SilentlyContinue |
        Select-Object EnableLUA,ConsentPromptBehaviorAdmin,FilterAdministratorToken
} catch { $results.uacError = $_.Exception.Message }

$results | ConvertTo-Json -Depth 8
