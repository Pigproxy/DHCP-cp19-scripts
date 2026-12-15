# Bash Handbook

Use bounded read-only Bash pipelines:

```bash
awk -F: '$3 == 0 || $3 >= 1000 {print $1, $3, $6, $7}' /etc/passwd
grep -Ev '^[[:space:]]*(#|$)' /etc/ssh/sshd_config
systemctl --failed
systemctl is-enabled <unit-name>
ufw status verbose
ss -ltnp
stat -c '%n %A %a %U %G' /etc/passwd /etc/shadow
find /tmp /var/tmp -type f -perm -0002 -maxdepth 2 -ls
```

The last `find` example identifies world-writable files and may require a
bounded path. Do not use `find` to recursively rewrite permissions.
