# Linux Handbook

```bash
cat /etc/os-release
getent passwd
getent group
grep -Ev '^[[:space:]]*(#|$)' /etc/ssh/sshd_config
sudo -n -l
systemctl list-units --type=service --all --no-pager
ss -ltn
ss -lun
ip -brief address
ip route
stat /etc/passwd /etc/group /etc/shadow /etc/sudoers
dpkg-query -W
rpm -qa
apt-get -s upgrade
```

Active configuration is not necessarily complete: include directives, drop-ins,
package alternatives, and distribution defaults may alter effective behavior.
