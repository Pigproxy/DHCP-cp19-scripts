#!/usr/bin/env python3
"""Generate a report from JSON scan results."""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from cyberpatriot.findings import Finding, ScanResult, Severity
from cyberpatriot.reporting import generate_report


def load_results(path: str) -> list[ScanResult]:
    data = json.loads(Path(path).read_text(encoding="utf-8"))
    results = []
    for item in data:
        findings = [
            Finding(f["identifier"], f["title"], Severity(f["severity"]),
                    f["description"], f.get("evidence", {}),
                    f.get("recommendation", ""), f.get("verification_status", "unverified"))
            for f in item.get("findings", [])
        ]
        results.append(ScanResult(item["scanner_name"], item["hostname"],
                                  item["operating_system"], item["timestamp"], findings,
                                  item.get("errors", [])))
    return results


def main() -> int:
    parser = argparse.ArgumentParser(description="Convert CYBERPATRIOT-HQ JSON results")
    parser.add_argument("input")
    parser.add_argument("--format", choices=("json", "csv", "html"), default="html")
    parser.add_argument("--output", default="10-REPORTS")
    args = parser.parse_args()
    results = load_results(args.input)
    path = generate_report(results, args.output, "converted-report", args.format)
    print(path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
