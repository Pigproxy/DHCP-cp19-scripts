# Linux Audit Guidance

Ubuntu, Debian, and Linux Mint use distribution-aware inventory. The tooling
reads `/etc/passwd`, `/etc/group`, SSH and sudo metadata, package databases,
services, firewall state, listeners, and sensitive path modes without printing
password hashes or private authentication material.
