# Architecture

- `cyberpatriot/platform_detect.py`: OS and platform metadata.
- `cyberpatriot/scanners/`: independent read-only scanner modules.
- `cyberpatriot/findings.py`: finding and severity data models.
- `cyberpatriot/reporting.py`: JSON, CSV, and HTML output.
- `cyberpatriot/requirements_parser.py`: conservative TXT/Markdown parser.
- `cyberpatriot/safety.py`: read-only enforcement guard.
- `06-MASTER-SCRIPTS/master.py`: user-facing launcher.
- `06-MASTER-SCRIPTS/windows-audit.ps1`: direct Windows PowerShell audit.
- `06-MASTER-SCRIPTS/linux-audit.sh`: direct Linux shell audit.

No scanner invokes destructive commands. Evidence is redacted for common secret
field names before evidence files are written.
