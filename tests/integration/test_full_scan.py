"""Integration tests for the full scan pipeline.

Verifies that a complete audit run produces a valid report with
all expected sections, scores, and findings structure, using
mocked system commands to avoid actual system inspection.
"""

from unittest.mock import patch

from mac_audit.core.models import AuditConfig, OutputFormat, ScanMode
from mac_audit.core.runner import AuditRunner
from mac_audit.utils.command import CommandResult


def _mock_run_command(*args, **kwargs):
    """Universal mock returning a safe default for any system command."""
    return CommandResult(
        success=True,
        stdout="",
        stderr="",
        return_code=0,
    )


class TestFullScanPipeline:
    """Integration tests for end-to-end full scan execution."""

    def test_full_scan_produces_report(self, populated_registry):
        """A full scan run produces a report with all sections."""
        config = AuditConfig(
            scan_mode=ScanMode.FULL,
            output_formats=[OutputFormat.TERMINAL],
            sudo_declined=True,
        )

        with patch("mac_audit.utils.command.run_command", side_effect=_mock_run_command):
            with patch("mac_audit.checks.applications.running_processes.run_command", side_effect=_mock_run_command):
                with patch("mac_audit.checks.applications.app_permissions.os.path.exists", return_value=False):
                    runner = AuditRunner(config)
                    report = runner.run()

        assert report.report_id
        assert report.timestamp
        assert report.mac_os_version
        assert report.hostname
        assert report.scan_mode == ScanMode.FULL
        assert len(report.sections) >= 1
        assert 0 <= report.overall_score <= 100

    def test_section_scan_produces_single_section(self, populated_registry):
        """A section scan produces a report with exactly one section."""
        config = AuditConfig(
            scan_mode=ScanMode.SECTION,
            target_section="system",
            output_formats=[OutputFormat.TERMINAL],
            sudo_declined=True,
        )

        with patch("mac_audit.utils.command.run_command", side_effect=_mock_run_command):
            runner = AuditRunner(config)
            report = runner.run()

        assert len(report.sections) == 1
        assert report.sections[0].section_id == "system"

    def test_report_generation_json(self, populated_registry, tmp_path):
        """Full scan with JSON format creates a report file."""
        config = AuditConfig(
            scan_mode=ScanMode.SECTION,
            target_section="firewall",
            output_formats=[OutputFormat.TERMINAL, OutputFormat.JSON],
            output_dir=str(tmp_path),
            sudo_declined=True,
        )

        with patch("mac_audit.utils.command.run_command", side_effect=_mock_run_command):
            runner = AuditRunner(config)
            report = runner.run()
            generated = runner.generate_reports(report)

        assert len(generated) >= 1
        assert any("json" in p.lower() for p in generated)
