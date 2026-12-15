# Cisco IOS Command Handbook

Every configuration command must be manually approved. Show commands are read-only.

| Category | Command | Purpose | Output | Look for | Security relevance | Type |
|---|---|---|---|---|---|---|
| Basic | `show version` | Device and IOS information | Model, image, uptime | Unsupported IOS, uptime, unexpected model | Vulnerability and inventory context | Read-only |
| Basic | `show running-config` | Full active configuration | All active settings | Cleartext secrets, unnecessary services, weak settings | Identify hardening gaps | Read-only |
| Basic | `show startup-config` | Saved configuration | NVRAM config | Mismatch with running config | Confirm persistence | Read-only |
| Basic | `show clock` | Device time | Date/time/timezone | Incorrect time | Logging and certificate accuracy | Read-only |
| Interface | `show ip interface brief` | Interface and address summary | IP/line/protocol status | Unexpected up interfaces or addresses | Unauthorized network exposure | Read-only |
| Interface | `show interfaces status` | Switch-port status | VLAN, speed, duplex, status | Active unused ports | Physical network exposure | Read-only |
| Interface | `show interfaces` | Detailed interface counters | Errors, drops, protocol state | Excessive errors or duplex mismatch | Availability and link integrity | Read-only |
| VLAN | `show vlan brief` | VLAN inventory | VLAN, name, ports | Unexpected VLANs or membership | Segmentation review | Read-only |
| VLAN | `show interfaces trunk` | Trunk configuration/status | Encapsulation, native VLAN, allowed VLANs | Native VLAN mismatch, unnecessary allowed VLANs | VLAN hop risk | Read-only |
| Routing | `show ip route` | IPv4 routes | Connected/static/dynamic routes | Unauthorized routes or gateways | Traffic redirection risk | Read-only |
| Routing | `show ipv6 route` | IPv6 routes | IPv6 route table | Unexpected IPv6 routing | Dual-stack exposure | Read-only |
| ACL | `show access-lists` | ACL definitions | Named/numbered ACL entries | Permissive `permit any` rules | Filtering enforcement | Read-only |
| Status | `show processes cpu` | CPU utilization | CPU/process percentages | Sustained high CPU | Availability/doS indicators | Read-only |
| Status | `show logging` | Local logs | Events and severity | Authentication failures or changes | Incident context | Read-only |
| Security | `show users` | Active CLI users | User, line, location | Unrecognized sessions | Unauthorized access | Read-only |
| Security | `show ssh` | SSH sessions/status | SSH connections | Unexpected connections | Remote access review | Read-only |
| Backup | `copy running-config startup-config` | Save current config | Transfer confirmation | **Changes configuration**; obtain approval | Persistence | Configuration |
| Config | `configure terminal` | Enter configuration mode | Prompt changes | **Changes configuration**; use only for approved edits | Privileged write mode | Configuration |

## Verification
After an approved change, use `show running-config`, `show ip interface brief`,
`show vlan brief`, `show ip route`, and the relevant ACL command. Confirm
connectivity and restore the prior configuration if service is disrupted.
