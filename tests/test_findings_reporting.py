import json

from cyberpatriot.findings import Finding, ScanResult, Severity
from cyberpatriot.reporting import generate_report


def test_severity_and_json_export(tmp_path):
    finding = Finding("TEST-001", "Test finding", Severity.HIGH,
                      "Description", {"value": "confirmed"},
                      "Review manually", "verified")
    result = ScanResult("test", "host", "Linux test", findings=[finding])
    path = generate_report([result], str(tmp_path), "test", "json")
    data = json.loads(path.read_text(encoding="utf-8"))
    assert data[0]["findings"][0]["severity"] == "HIGH"


def test_csv_and_html_exports(tmp_path):
    finding = Finding("TEST-002", "CSV finding", Severity.INFORMATIONAL,
                      "Observation")
    result = ScanResult("test", "host", "Linux test", findings=[finding])
    csv_path = generate_report([result], str(tmp_path), "test", "csv")
    html_path = generate_report([result], str(tmp_path), "test", "html")
    assert "test.csv" == csv_path.name
    assert "test.html" == html_path.name
    assert "Scan Summary" in html_path.read_text(encoding="utf-8")
