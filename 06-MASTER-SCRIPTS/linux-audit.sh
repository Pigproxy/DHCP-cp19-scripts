#!/usr/bin/env bash
# Read-only Linux audit helper. It does not modify accounts, files, services,
# firewall rules, packages, or SSH configuration.
set -u

printf '=== CYBERPATRIOT-HQ Linux Audit ===\n'
printf 'Hostname: '; hostname 2>/dev/null || true
printf 'Distribution: '; cat /etc/os-release 2>/dev/null | grep '^PRETTY_NAME=' | cut -d= -f2- | tr -d '"' || true

printf '\n=== Local Accounts (metadata only) ===\n'
awk -F: '$3 == 0 || $3 >= 1000 {print $1 "\tuid=" $3 "\tgid=" $4 "\thome=" $6 "\tshell=" $7}' /etc/passwd 2>/dev/null || true

printf '\n=== Administrative Groups ===\n'
grep -E '^(sudo|wheel|adm):' /etc/group 2>/dev/null || true

printf '\n=== Sudo Configuration Metadata ===\n'
if command -v sudo >/dev/null 2>&1; then
    sudo -n -l 2>/dev/null || printf 'Sudo list requires elevated access or sudo is unavailable.\n'
else
    printf 'sudo command is not installed.\n'
fi

printf '\n=== SSH Active Configuration ===\n'
grep -Ev '^[[:space:]]*(#|$)' /etc/ssh/sshd_config 2>/dev/null || true

printf '\n=== UFW Status ===\n'
if command -v ufw >/dev/null 2>&1; then ufw status verbose 2>&1 || true
else printf 'ufw is not installed.\n'; fi

printf '\n=== Services ===\n'
if command -v systemctl >/dev/null 2>&1; then systemctl list-units --type=service --all --no-pager 2>&1 || true
else service --status-all 2>&1 || true; fi

printf '\n=== Listening Ports ===\n'
if command -v ss >/dev/null 2>&1; then ss -ltn 2>/dev/null; ss -lun 2>/dev/null
elif command -v netstat >/dev/null 2>&1; then netstat -ltn 2>/dev/null; netstat -lun 2>/dev/null
else printf 'Neither ss nor netstat is installed.\n'; fi

printf '\n=== Package Inventory Summary ===\n'
if command -v dpkg-query >/dev/null 2>&1; then dpkg-query -W -f='${Package}\t${Version}\n' 2>/dev/null | sed -n '1,500p'
elif command -v rpm >/dev/null 2>&1; then rpm -qa 2>/dev/null | sed -n '1,500p'
else printf 'No supported package database found.\n'; fi

printf '\n=== Sensitive Path Permissions ===\n'
stat -c '%n\tmode=%A (%a)\towner=%U\tgroup=%G' \
    /etc/passwd /etc/group /etc/shadow /etc/sudoers /etc/ssh/sshd_config /boot /tmp 2>/dev/null || true
