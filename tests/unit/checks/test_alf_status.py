"""Tests for mac_audit.checks.firewall.alf_status check.

Verifies that AlfStatusCheck correctly interprets ALF globalstate
to determine firewall status.
"""

from mac_audit.checks.firewall.alf_status import AlfStatusCheck
from mac_audit.core.models import Severity, Status
from mac_audit.utils.command import CommandResult


class TestAlfStatusCheck:
    """Tests for AlfStatusCheck with mocked command output."""

    def test_firewall_enabled_mode1_returns_pass(self, mocker):
        """Globalstate 1 (specific services) produces PASS."""
        mocker.patch(
            "mac_audit.checks.firewall.alf_status.run_command",
            return_value=CommandResult(
                success=True, stdout="1\n", stderr="", return_code=0,
            ),
        )
        check = AlfStatusCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS

    def test_firewall_enabled_mode2_returns_pass(self, mocker):
        """Globalstate 2 (essential services only) produces PASS."""
        mocker.patch(
            "mac_audit.checks.firewall.alf_status.run_command",
            return_value=CommandResult(
                success=True, stdout="2\n", stderr="", return_code=0,
            ),
        )
        check = AlfStatusCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS

    def test_firewall_disabled_returns_fail(self, mocker):
        """Globalstate 0 (off) produces a FAIL HIGH finding."""
        mocker.patch(
            "mac_audit.checks.firewall.alf_status.run_command",
            return_value=CommandResult(
                success=True, stdout="0\n", stderr="", return_code=0,
            ),
        )
        check = AlfStatusCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.FAIL
        assert result.findings[0].severity == Severity.HIGH

    def test_command_failure_returns_error(self, mocker):
        """defaults read failure produces an error."""
        mocker.patch(
            "mac_audit.checks.firewall.alf_status.run_command",
            return_value=CommandResult(
                success=False, stdout="", stderr="not found", return_code=1,
            ),
        )
        check = AlfStatusCheck()
        result = check.run()

        assert result.error

    def test_check_metadata(self):
        """AlfStatusCheck class attributes are correctly set."""
        assert AlfStatusCheck.check_id == "firewall.alf_status"
        assert AlfStatusCheck.section == "firewall"
        assert AlfStatusCheck.requires_sudo is False
