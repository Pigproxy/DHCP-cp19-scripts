# Networking Handbook

- Windows: `ipconfig /all`, `route print`, `Get-NetTCPConnection`
- Linux: `ip address`, `ip route`, `resolvectl status`, `ss -ltn`
- DNS: `nslookup`, `dig`, or `resolvectl` where installed
- Connectivity: `ping` is a basic reachability check, not an authorization test
- Port state: `ss`/`netstat` inventory local listeners; do not perform remote discovery

Do not scan addresses outside the explicitly authorized competition network.
