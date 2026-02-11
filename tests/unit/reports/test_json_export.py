"""Tests for mac_audit.reports.json_export JSON exporter.

Verifies that the JsonExporter correctly serializes audit reports
to valid, readable JSON files containing all expected report data.
"""

import json
from pathlib import Path

from mac_audit.reports.json_export import JsonExporter


class TestJsonExporter:
    """Tests for JsonExporter file creation and content validation."""

    def test_export_creates_file(self, sample_report, tmp_path):
        """Exporting creates a JSON file in the specified directory."""
        exporter = JsonExporter(sample_report)
        filepath = exporter.export(tmp_path)

        assert filepath.exists()
        assert filepath.suffix == ".json"
        assert filepath.parent == tmp_path

    def test_export_valid_json(self, sample_report, tmp_path):
        """Exported file contains valid, parseable JSON."""
        exporter = JsonExporter(sample_report)
        filepath = exporter.export(tmp_path)

        content = filepath.read_text()
        data = json.loads(content)
        assert isinstance(data, dict)

    def test_export_contains_report_data(self, sample_report, tmp_path):
        """Exported JSON includes key report fields and nested structures."""
        exporter = JsonExporter(sample_report)
        filepath = exporter.export(tmp_path)

        data = json.loads(filepath.read_text())

        assert data["report_id"] == "test-1234"
        assert data["hostname"] == "test-mac.local"
        assert data["mac_os_version"] == "15.2"
        assert data["scan_mode"] == "full"
        assert data["overall_score"] == 75.0

        # Verify nested sections data
        assert len(data["sections"]) == 1
        section = data["sections"][0]
        assert section["section_id"] == "system"
        assert section["section_name"] == "System Configuration"
        assert len(section["checks"]) == 1

        # Verify nested findings
        check = section["checks"][0]
        assert len(check["findings"]) == 2
        assert check["check_id"] == "system.sip_status"

    def test_export_creates_parent_directories(self, sample_report, tmp_path):
        """Exporting creates intermediate directories if they do not exist."""
        nested_dir = tmp_path / "a" / "b" / "c"
        exporter = JsonExporter(sample_report)
        filepath = exporter.export(nested_dir)

        assert filepath.exists()
        assert nested_dir.exists()

    def test_export_filename_contains_timestamp(self, sample_report, tmp_path):
        """Exported filename includes the report timestamp."""
        exporter = JsonExporter(sample_report)
        filepath = exporter.export(tmp_path)

        assert "20250115" in filepath.name
        assert "mac-audit-report" in filepath.name
