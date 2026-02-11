"""Tests for mac_audit.core.runner AuditRunner.

Verifies that the AuditRunner correctly orchestrates scan execution,
score computation, and report generation based on configuration.
"""

from unittest.mock import MagicMock, patch

from mac_audit.core.models import (
    AuditConfig,
    CheckResult,
    Finding,
    OutputFormat,
    ScanMode,
    SectionResult,
    Severity,
    Status,
)
from mac_audit.core.runner import AuditRunner


def _make_check_result(check_id="system.sip_status", section="system"):
    """Create a sample CheckResult for testing."""
    return CheckResult(
        check_id=check_id,
        check_name="Test Check",
        section=section,
        findings=[Finding(
            check_id=check_id,
            title="Test finding",
            status=Status.PASS,
            severity=Severity.INFO,
            description="Test",
        )],
    )


def _make_section_result(section_id="system"):
    """Create a sample SectionResult for testing."""
    return SectionResult(
        section_id=section_id,
        section_name="System Configuration",
        checks=[_make_check_result(section=section_id)],
    )


class TestAuditRunnerRun:
    """Tests for AuditRunner.run() method."""

    def test_full_scan_mode_calls_all_scanners(self, mocker, populated_registry):
        """Full scan mode runs all registered scanners."""
        config = AuditConfig(scan_mode=ScanMode.FULL)
        runner = AuditRunner(config)

        mocker.patch.object(runner, "_run_full_scan", return_value=[_make_section_result()])
        mocker.patch("mac_audit.core.runner.compute_section_score", return_value=95.0)
        mocker.patch("mac_audit.core.runner.compute_overall_score", return_value=95.0)

        report = runner.run()

        assert report.sections
        assert report.overall_score == 95.0
        runner._run_full_scan.assert_called_once()

    def test_section_scan_mode_runs_single_section(self, mocker, populated_registry):
        """Section scan mode runs only the targeted section."""
        config = AuditConfig(scan_mode=ScanMode.SECTION, target_section="system")
        runner = AuditRunner(config)

        mocker.patch.object(runner, "_run_section_scan", return_value=[_make_section_result()])
        mocker.patch("mac_audit.core.runner.compute_section_score", return_value=90.0)
        mocker.patch("mac_audit.core.runner.compute_overall_score", return_value=90.0)

        report = runner.run()

        assert len(report.sections) == 1
        runner._run_section_scan.assert_called_once()

    def test_check_scan_mode_runs_single_check(self, mocker, populated_registry):
        """Check scan mode runs only the targeted check."""
        config = AuditConfig(scan_mode=ScanMode.CHECK, target_check="system.sip_status")
        runner = AuditRunner(config)

        mocker.patch.object(runner, "_run_single_check", return_value=[_make_section_result()])
        mocker.patch("mac_audit.core.runner.compute_section_score", return_value=100.0)
        mocker.patch("mac_audit.core.runner.compute_overall_score", return_value=100.0)

        report = runner.run()

        assert report.sections
        runner._run_single_check.assert_called_once()


class TestAuditRunnerReports:
    """Tests for AuditRunner.generate_reports() method."""

    def test_terminal_format_renders_to_console(self, mocker, populated_registry):
        """Terminal format calls TerminalRenderer.render()."""
        config = AuditConfig(
            scan_mode=ScanMode.FULL,
            output_formats=[OutputFormat.TERMINAL],
        )
        runner = AuditRunner(config)

        mock_renderer = MagicMock()
        mocker.patch("mac_audit.core.runner.TerminalRenderer", return_value=mock_renderer)

        from mac_audit.core.models import AuditReport
        from datetime import datetime, timezone

        report = AuditReport(
            report_id="test",
            timestamp=datetime.now(timezone.utc),
            mac_os_version="15.0",
            hostname="test",
            scan_mode=ScanMode.FULL,
            sections=[],
        )

        generated = runner.generate_reports(report)

        mock_renderer.render.assert_called_once()
        assert generated == []

    def test_json_format_exports_file(self, mocker, populated_registry, tmp_path):
        """JSON format creates a report file."""
        config = AuditConfig(
            scan_mode=ScanMode.FULL,
            output_formats=[OutputFormat.JSON],
            output_dir=str(tmp_path),
        )
        runner = AuditRunner(config)

        mock_exporter = MagicMock()
        mock_exporter.export.return_value = tmp_path / "report.json"
        mocker.patch("mac_audit.core.runner.JsonExporter", return_value=mock_exporter)

        from mac_audit.core.models import AuditReport
        from datetime import datetime, timezone

        report = AuditReport(
            report_id="test",
            timestamp=datetime.now(timezone.utc),
            mac_os_version="15.0",
            hostname="test",
            scan_mode=ScanMode.FULL,
            sections=[],
        )

        generated = runner.generate_reports(report)

        assert len(generated) == 1
