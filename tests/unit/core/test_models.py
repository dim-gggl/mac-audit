"""Tests for mac_audit.core.models dataclasses and enums.

Verifies that all dataclasses are correctly instantiated with expected
defaults, that enum values match their string representations, and
that field types are consistent.
"""

from datetime import datetime, timezone

from mac_audit.core.models import (
    AuditConfig,
    AuditReport,
    CheckResult,
    Finding,
    OutputFormat,
    ScanMode,
    SectionResult,
    Severity,
    Status,
)


class TestSeverityEnum:
    """Tests for the Severity enumeration values."""

    def test_all_severity_values(self):
        """All expected severity levels exist with correct string values."""
        assert Severity.CRITICAL.value == "critical"
        assert Severity.HIGH.value == "high"
        assert Severity.MEDIUM.value == "medium"
        assert Severity.LOW.value == "low"
        assert Severity.INFO.value == "info"

    def test_severity_count(self):
        """Severity enum has exactly five members."""
        assert len(Severity) == 5


class TestStatusEnum:
    """Tests for the Status enumeration values."""

    def test_all_status_values(self):
        """All expected status levels exist with correct string values."""
        assert Status.PASS.value == "pass"
        assert Status.FAIL.value == "fail"
        assert Status.WARNING.value == "warning"
        assert Status.ERROR.value == "error"
        assert Status.SKIPPED.value == "skipped"

    def test_status_count(self):
        """Status enum has exactly five members."""
        assert len(Status) == 5


class TestScanModeEnum:
    """Tests for the ScanMode enumeration values."""

    def test_all_scan_mode_values(self):
        """All expected scan modes exist with correct string values."""
        assert ScanMode.FULL.value == "full"
        assert ScanMode.SECTION.value == "section"
        assert ScanMode.CHECK.value == "check"


class TestOutputFormatEnum:
    """Tests for the OutputFormat enumeration values."""

    def test_all_output_format_values(self):
        """All expected output formats exist with correct string values."""
        assert OutputFormat.TERMINAL.value == "terminal"
        assert OutputFormat.JSON.value == "json"
        assert OutputFormat.HTML.value == "html"
        assert OutputFormat.ALL.value == "all"


class TestFinding:
    """Tests for the Finding dataclass creation and defaults."""

    def test_finding_required_fields(self):
        """Finding can be created with only required fields."""
        finding = Finding(
            check_id="test.check",
            title="Test Finding",
            status=Status.PASS,
            severity=Severity.INFO,
            description="A test finding.",
        )
        assert finding.check_id == "test.check"
        assert finding.title == "Test Finding"
        assert finding.status == Status.PASS
        assert finding.severity == Severity.INFO
        assert finding.description == "A test finding."

    def test_finding_defaults(self):
        """Finding default values are empty/false for optional fields."""
        finding = Finding(
            check_id="test.check",
            title="Test",
            status=Status.PASS,
            severity=Severity.INFO,
            description="desc",
        )
        assert finding.details == {}
        assert finding.recommendation == ""
        assert finding.remediation_command == ""
        assert finding.requires_sudo is False

    def test_finding_with_all_fields(self, sample_finding):
        """Finding created with all fields retains every value."""
        assert sample_finding.check_id == "system.sip_status"
        assert sample_finding.status == Status.FAIL
        assert sample_finding.severity == Severity.CRITICAL
        assert sample_finding.details["raw_output"]
        assert sample_finding.recommendation
        assert sample_finding.remediation_command == "csrutil enable"


class TestCheckResult:
    """Tests for the CheckResult dataclass creation and defaults."""

    def test_check_result_required_fields(self):
        """CheckResult can be created with only required fields."""
        result = CheckResult(
            check_id="test.check",
            check_name="Test Check",
            section="test",
        )
        assert result.check_id == "test.check"
        assert result.check_name == "Test Check"
        assert result.section == "test"

    def test_check_result_defaults(self):
        """CheckResult defaults to empty findings, zero duration, no error."""
        result = CheckResult(
            check_id="test.check",
            check_name="Test",
            section="test",
        )
        assert result.duration_ms == 0.0
        assert result.findings == []
        assert result.error == ""

    def test_check_result_with_findings(self, sample_check_result):
        """CheckResult with findings stores them correctly."""
        assert len(sample_check_result.findings) == 2
        assert sample_check_result.duration_ms == 12.5


class TestSectionResult:
    """Tests for the SectionResult dataclass creation and defaults."""

    def test_section_result_required_fields(self):
        """SectionResult can be created with only required fields."""
        section = SectionResult(
            section_id="system",
            section_name="System Configuration",
        )
        assert section.section_id == "system"
        assert section.section_name == "System Configuration"

    def test_section_result_defaults(self):
        """SectionResult defaults to empty checks, score 100, zero duration."""
        section = SectionResult(
            section_id="system",
            section_name="System",
        )
        assert section.checks == []
        assert section.score == 100.0
        assert section.duration_ms == 0.0


class TestAuditReport:
    """Tests for the AuditReport dataclass creation and defaults."""

    def test_audit_report_required_fields(self):
        """AuditReport can be created with all required fields."""
        report = AuditReport(
            report_id="abc-123",
            timestamp=datetime.now(timezone.utc),
            mac_os_version="15.2",
            hostname="mac.local",
            scan_mode=ScanMode.FULL,
        )
        assert report.report_id == "abc-123"
        assert report.hostname == "mac.local"

    def test_audit_report_defaults(self):
        """AuditReport defaults to empty sections, score 100, zero duration."""
        report = AuditReport(
            report_id="abc",
            timestamp=datetime.now(timezone.utc),
            mac_os_version="15.2",
            hostname="mac",
            scan_mode=ScanMode.FULL,
        )
        assert report.sections == []
        assert report.overall_score == 100.0
        assert report.duration_ms == 0.0
        assert report.metadata == {}


class TestAuditConfig:
    """Tests for the AuditConfig dataclass creation and defaults."""

    def test_audit_config_defaults(self, audit_config):
        """AuditConfig defaults match expected values."""
        assert audit_config.scan_mode == ScanMode.FULL
        assert audit_config.target_section == ""
        assert audit_config.target_check == ""
        assert audit_config.output_dir == "./mac-audit-reports"
        assert audit_config.output_formats == [OutputFormat.TERMINAL]
        assert audit_config.sudo_authorized is False
        assert audit_config.sudo_declined is False
        assert audit_config.verbose is False

    def test_audit_config_custom_values(self):
        """AuditConfig accepts custom values for all fields."""
        config = AuditConfig(
            scan_mode=ScanMode.SECTION,
            target_section="network",
            output_dir="/tmp/reports",
            sudo_authorized=True,
            verbose=True,
        )
        assert config.scan_mode == ScanMode.SECTION
        assert config.target_section == "network"
        assert config.output_dir == "/tmp/reports"
        assert config.sudo_authorized is True
        assert config.verbose is True
