# Windows Server Workflow

1. Identify Server 2019/2022, role, domain membership, DNS/DHCP status, and
   supplied server requirements.
2. Run the read-only Windows audit.
3. Inspect local and domain users only if RSAT/AD tools are present and
   authorized. CYBERPATRIOT-HQ does not assume domain tooling.
4. Review DNS/DHCP zones, scopes, and service state through native read-only
   tools; do not modify identity or domain configuration automatically.
5. Verify remote management, firewall profiles, ACLs, updates, and critical
   server services.
6. Record all server changes and validate clients after each change.
