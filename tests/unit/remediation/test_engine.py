"""Tests for mac_audit.remediation.engine RemediationEngine.

Verifies that the RemediationEngine correctly extracts remediable
findings, displays them, and executes remediation commands.
"""

from unittest.mock import MagicMock

from mac_audit.core.models import (
    AuditReport,
    CheckResult,
    Finding,
    ScanMode,
    SectionResult,
    Severity,
    Status,
)
from mac_audit.core.sudo import SudoManager
from mac_audit.remediation.actions import ActionStatus
from mac_audit.remediation.engine import RemediationEngine
from mac_audit.utils.command import CommandResult


def _make_report_with_remediation():
    """Create a report with remediable findings."""
    finding_remediable = Finding(
        check_id="firewall.alf_status",
        title="Firewall is DISABLED",
        status=Status.FAIL,
        severity=Severity.HIGH,
        description="ALF is off.",
        remediation_command="sudo defaults write /Library/Preferences/com.apple.alf globalstate -int 1",
        requires_sudo=True,
    )
    finding_pass = Finding(
        check_id="system.sip_status",
        title="SIP is enabled",
        status=Status.PASS,
        severity=Severity.INFO,
        description="All good.",
    )
    check_result = CheckResult(
        check_id="firewall.alf_status",
        check_name="ALF Status",
        section="firewall",
        findings=[finding_remediable, finding_pass],
    )
    section = SectionResult(
        section_id="firewall",
        section_name="Firewall",
        checks=[check_result],
    )
    from datetime import datetime, timezone

    return AuditReport(
        report_id="test",
        timestamp=datetime.now(timezone.utc),
        mac_os_version="15.0",
        hostname="test",
        scan_mode=ScanMode.FULL,
        sections=[section],
    )


class TestRemediationEngine:
    """Tests for RemediationEngine operations."""

    def test_get_remediable_findings_filters_correctly(self):
        """Only FAIL/WARNING findings with remediation_command are returned."""
        report = _make_report_with_remediation()
        engine = RemediationEngine(report, SudoManager(pre_authorized=True))

        findings = engine.get_remediable_findings()

        assert len(findings) == 1
        assert findings[0].title == "Firewall is DISABLED"

    def test_get_remediable_findings_empty_report(self):
        """Empty report produces no remediable findings."""
        from datetime import datetime, timezone

        report = AuditReport(
            report_id="test",
            timestamp=datetime.now(timezone.utc),
            mac_os_version="15.0",
            hostname="test",
            scan_mode=ScanMode.FULL,
            sections=[],
        )
        engine = RemediationEngine(report, SudoManager())

        assert engine.get_remediable_findings() == []

    def test_execute_findings_success(self, mocker):
        """Successful command execution produces SUCCESS action."""
        report = _make_report_with_remediation()
        engine = RemediationEngine(report, SudoManager(pre_authorized=True))

        mocker.patch(
            "mac_audit.remediation.engine.run_command",
            return_value=CommandResult(
                success=True, stdout="", stderr="", return_code=0,
            ),
        )

        findings = engine.get_remediable_findings()
        actions = engine._execute_findings(findings)

        assert len(actions) == 1
        assert actions[0].status == ActionStatus.SUCCESS

    def test_execute_findings_skipped_without_sudo(self, mocker):
        """Missing sudo produces SKIPPED action."""
        report = _make_report_with_remediation()
        engine = RemediationEngine(report, SudoManager(pre_declined=True))

        findings = engine.get_remediable_findings()
        actions = engine._execute_findings(findings)

        assert len(actions) == 1
        assert actions[0].status == ActionStatus.SKIPPED
