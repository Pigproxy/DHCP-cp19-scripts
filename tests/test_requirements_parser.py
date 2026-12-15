import tempfile
from pathlib import Path

from cyberpatriot.requirements_parser import extract_requirements, export_checklist


def test_requirements_parser_filters_and_exports(tmp_path):
    source = tmp_path / "README.md"
    source.write_text("# Readme\nDisable unauthorized administrator accounts.\nThis is unrelated prose.\nEnable the firewall.\n", encoding="utf-8")
    items = extract_requirements(source)
    assert len(items) == 2
    assert all(item["status"].startswith("UNVERIFIED") for item in items)
    paths = export_checklist(items, str(tmp_path))
    assert (tmp_path / "requirements.json").exists()
    assert (tmp_path / "requirements.csv").exists()


def test_parser_rejects_pdf():
    try:
        extract_requirements("requirements.pdf")
    except ValueError:
        return
    raise AssertionError("PDF should be rejected")
