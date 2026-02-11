"""Tests for mac_audit.reports.html_export HtmlExporter.

Verifies that the HtmlExporter correctly renders an AuditReport
to a standalone HTML file using the Jinja2 template.
"""

from pathlib import Path

from mac_audit.reports.html_export import HtmlExporter


class TestHtmlExporter:
    """Tests for HtmlExporter HTML report generation."""

    def test_export_creates_html_file(self, sample_report, tmp_path):
        """Export creates an HTML file in the output directory."""
        exporter = HtmlExporter(sample_report)
        result_path = exporter.export(tmp_path)

        assert result_path.exists()
        assert result_path.suffix == ".html"

    def test_export_contains_report_data(self, sample_report, tmp_path):
        """Generated HTML contains key report data."""
        exporter = HtmlExporter(sample_report)
        result_path = exporter.export(tmp_path)

        content = result_path.read_text(encoding="utf-8")
        assert sample_report.hostname in content
        assert "75" in content  # overall score

    def test_export_creates_directory(self, sample_report, tmp_path):
        """Export creates the output directory if it does not exist."""
        output_dir = tmp_path / "reports" / "subdir"
        exporter = HtmlExporter(sample_report)
        result_path = exporter.export(output_dir)

        assert output_dir.exists()
        assert result_path.exists()

    def test_export_filename_contains_timestamp(self, sample_report, tmp_path):
        """Generated filename includes the report timestamp."""
        exporter = HtmlExporter(sample_report)
        result_path = exporter.export(tmp_path)

        assert "20250115" in result_path.name
        assert "mac-audit-report" in result_path.name
