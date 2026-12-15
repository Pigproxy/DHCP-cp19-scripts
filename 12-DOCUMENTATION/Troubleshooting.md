# Troubleshooting

- **PowerShell unavailable:** On Linux hosts, Windows-specific PowerShell checks
  are skipped. Install PowerShell only in a Windows analysis environment.
- **Permission denied:** Run only under the team's approved local context.
  Elevation changes evidence scope, not tool safety.
- **No service manager:** The Linux service scan falls back to `service --status-all`.
- **No UFW command:** The firewall scan reports the missing command or checks
  nftables/iptables when supported.
- **PDF requirements:** PDF support is intentionally not enabled. Convert the
  document to TXT or Markdown first.
- **Missing Python module:** Activate `.venv` and reinstall requirements.
