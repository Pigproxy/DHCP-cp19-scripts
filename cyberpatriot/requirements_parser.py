"""Conservative competition requirements parser for TXT and Markdown."""

from __future__ import annotations

import csv
import json
import re
from pathlib import Path

KEYWORDS = {
    "Accounts": r"\b(user|account|password|login|administrator|sudo)\b",
    "Firewall": r"\b(firewall|inbound|outbound|ufw|port)\b",
    "Services": r"\b(service|daemon|startup|process)\b",
    "Updates": r"\b(update|patch|upgrade|cumulative)\b",
    "Remote Access": r"\b(ssh|rdp|remote desktop|telnet)\b",
    "Permissions": r"\b(permission|ownership|share|acl|writable)\b",
    "Applications": r"\b(application|software|program|package)\b",
    "Network": r"\b(network|dns|gateway|interface|vlan|routing)\b",
    "Policy": r"\b(policy|audit|logging|encryption|screen lock)\b",
}


def extract_requirements(path: str | Path) -> list[dict[str, str]]:
    source = Path(path)
    if source.suffix.lower() not in (".txt", ".md", ".markdown"):
        raise ValueError("Supported input formats are TXT and Markdown")
    text = source.read_text(encoding="utf-8", errors="replace")
    candidates = []
    for line_number, line in enumerate(text.splitlines(), 1):
        clean = re.sub(r"^#{1,6}\s*", "", line).strip()
        clean = re.sub(r"^[\s>*+\-]*", "", clean).strip()
        if len(clean) < 12:
            continue
        categories = [name for name, pattern in KEYWORDS.items()
                      if re.search(pattern, clean, re.IGNORECASE)]
        if categories:
            candidates.append({
                "source_line": str(line_number),
                "text": clean,
                "category": ", ".join(categories),
                "status": "UNVERIFIED - HUMAN REVIEW REQUIRED",
            })
    return candidates


def export_checklist(items: list[dict[str, str]], output_directory: str, base_name: str = "requirements") -> list[Path]:
    destination = Path(output_directory)
    destination.mkdir(parents=True, exist_ok=True)
    json_path = destination / f"{base_name}.json"
    csv_path = destination / f"{base_name}.csv"
    json_path.write_text(json.dumps(items, indent=2), encoding="utf-8")
    with csv_path.open("w", newline="", encoding="utf-8") as handle:
        writer = csv.DictWriter(handle, fieldnames=["source_line", "text", "category", "status"])
        writer.writeheader()
        writer.writerows(items)
    return [json_path, csv_path]
