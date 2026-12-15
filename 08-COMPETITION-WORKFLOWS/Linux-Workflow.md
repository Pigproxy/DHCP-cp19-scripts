# Linux Workflow

1. Read `README` requirements and determine the distribution and role.
2. Run the full read-only audit.
3. Review `/etc/passwd` metadata and privileged groups without printing hashes.
4. Inspect SSH and sudo configuration, UFW/firewall state, and listening ports.
5. Review enabled services and package updates.
6. Check sensitive file modes and ownership.
7. Make only documented, approved changes and verify connectivity.
