"""Tests for mac_audit.checks.system.sip_status SIP check.

Verifies that the SipStatusCheck correctly interprets csrutil output
to determine whether System Integrity Protection is enabled, disabled,
or could not be queried.
"""

from mac_audit.checks.system.sip_status import SipStatusCheck
from mac_audit.core.models import Severity, Status
from mac_audit.utils.command import CommandResult


class TestSipStatusCheck:
    """Tests for SipStatusCheck with mocked command output."""

    def test_sip_enabled_returns_pass(self, mocker):
        """SIP enabled output produces a PASS finding with INFO severity."""
        mocker.patch(
            "mac_audit.checks.system.sip_status.run_command",
            return_value=CommandResult(
                success=True,
                stdout="System Integrity Protection status: enabled.",
                stderr="",
                return_code=0,
            ),
        )
        check = SipStatusCheck()
        result = check.run()

        assert not result.error
        assert len(result.findings) == 1

        finding = result.findings[0]
        assert finding.status == Status.PASS
        assert finding.severity == Severity.INFO
        assert "enabled" in finding.title.lower()

    def test_sip_disabled_returns_fail(self, mocker):
        """SIP disabled output produces a FAIL finding with CRITICAL severity."""
        mocker.patch(
            "mac_audit.checks.system.sip_status.run_command",
            return_value=CommandResult(
                success=True,
                stdout="System Integrity Protection status: disabled.",
                stderr="",
                return_code=0,
            ),
        )
        check = SipStatusCheck()
        result = check.run()

        assert not result.error
        assert len(result.findings) == 1

        finding = result.findings[0]
        assert finding.status == Status.FAIL
        assert finding.severity == Severity.CRITICAL
        assert "disabled" in finding.title.lower()
        assert finding.recommendation

    def test_sip_command_fails_returns_error(self, mocker):
        """Command failure produces a CheckResult with an error message."""
        mocker.patch(
            "mac_audit.checks.system.sip_status.run_command",
            return_value=CommandResult(
                success=False,
                stdout="",
                stderr="csrutil: command not found",
                return_code=1,
            ),
        )
        check = SipStatusCheck()
        result = check.run()

        assert result.error
        assert "Failed to query SIP status" in result.error
        assert not result.findings

    def test_check_metadata(self):
        """SipStatusCheck class attributes are correctly set."""
        assert SipStatusCheck.check_id == "system.sip_status"
        assert SipStatusCheck.section == "system"
        assert SipStatusCheck.requires_sudo is False
