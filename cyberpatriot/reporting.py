"""JSON, CSV, and HTML report generation."""

from __future__ import annotations

import csv
import html
import json
from pathlib import Path
from typing import Iterable

from .findings import ScanResult


def generate_report(results: list[ScanResult], output_directory: str, base_name: str = "audit", format: str = "json") -> Path:
    destination = Path(output_directory)
    destination.mkdir(parents=True, exist_ok=True)
    format = format.lower()
    if format == "json":
        path = destination / f"{base_name}.json"
        path.write_text(json.dumps([result.to_dict() for result in results], indent=2), encoding="utf-8")
    elif format == "csv":
        path = destination / f"{base_name}.csv"
        with path.open("w", newline="", encoding="utf-8") as handle:
            writer = csv.DictWriter(handle, fieldnames=[
                "timestamp", "hostname", "operating_system", "scanner_name",
                "finding_id", "title", "severity", "description", "evidence",
                "recommendation", "verification_status",
            ])
            writer.writeheader()
            for result in results:
                for finding in result.findings:
                    writer.writerow({
                        "timestamp": result.timestamp,
                        "hostname": result.hostname,
                        "operating_system": result.operating_system,
                        "scanner_name": result.scanner_name,
                        "finding_id": finding.identifier,
                        "title": finding.title,
                        "severity": finding.severity.value,
                        "description": finding.description,
                        "evidence": json.dumps(finding.evidence),
                        "recommendation": finding.recommendation,
                        "verification_status": finding.verification_status,
                    })
    elif format == "html":
        path = destination / f"{base_name}.html"
        findings = [finding for result in results for finding in result.findings]
        counts = {level: sum(f.severity.value == level for f in findings)
                  for level in ("CRITICAL", "HIGH", "MEDIUM", "LOW", "INFORMATIONAL")}
        os_name = results[0].operating_system if results else "Unknown"
        timestamp = results[0].timestamp if results else ""
        rows = "".join(
            f"<tr><td>{html.escape(f.identifier)}</td><td>{html.escape(f.title)}</td>"
            f"<td class=\"{f.severity.value.lower()}\">{f.severity.value}</td>"
            f"<td>{html.escape(f.description)}</td>"
            f"<td><pre>{html.escape(json.dumps(f.evidence, indent=2))}</pre></td>"
            f"<td>{html.escape(f.recommendation)}</td>"
            f"<td>{html.escape(f.verification_status)}</td></tr>"
            for result in results for f in result.findings
        )
        path.write_text(_html_template(os_name, timestamp, counts, findings, rows), encoding="utf-8")
    else:
        raise ValueError(f"Unsupported report format: {format}")
    return path


def _html_template(os_name: str, timestamp: str, counts: dict[str, int],
                   findings: Iterable[object], rows: str) -> str:
    findings = list(findings)
    return f"""<!doctype html><html><head><meta charset="utf-8"><title>CYBERPATRIOT-HQ Audit Report</title>
<style>body{{font-family:Segoe UI,Arial,sans-serif;margin:2rem;color:#222}}h1{{color:#12335b}}
table{{border-collapse:collapse;width:100%}}th,td{{border:1px solid #ccc;padding:.5rem;vertical-align:top}}
th{{background:#e9f0f7}}.critical{{background:#7f1d1d;color:white}}.high{{background:#dc2626;color:white}}
.medium{{background:#f59e0b}}.low{{background:#3b82f6;color:white}}.informational{{background:#e5e7eb}}
pre{{white-space:pre-wrap}}</style></head><body><h1>CYBERPATRIOT-HQ Audit Report</h1>
<p><strong>Timestamp:</strong> {html.escape(timestamp)} &nbsp; <strong>Platform:</strong> {html.escape(os_name)}</p>
<h2>Scan Summary</h2><p>{len(findings)} findings</p>
<h2>Severity Breakdown</h2><table><tr><th>Severity</th><th>Count</th></tr>
{''.join(f'<tr><td>{html.escape(level)}</td><td>{count}</td></tr>' for level, count in counts.items())}</table>
<h2>Findings</h2><table><tr><th>ID</th><th>Title</th><th>Severity</th><th>Description</th><th>Evidence</th><th>Recommendation</th><th>Verification</th></tr>{rows}</table></body></html>"""
