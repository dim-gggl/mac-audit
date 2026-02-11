"""Tests for mac_audit.checks.firewall.stealth_mode check.

Verifies that StealthModeCheck correctly reads the ALF stealth
mode setting and produces appropriate findings.
"""

from mac_audit.checks.firewall.stealth_mode import StealthModeCheck
from mac_audit.core.models import Severity, Status
from mac_audit.utils.command import CommandResult


class TestStealthModeCheck:
    """Tests for StealthModeCheck with mocked command output."""

    def test_stealth_enabled_returns_pass(self, mocker):
        """Stealth mode enabled (1) produces a PASS finding."""
        mocker.patch(
            "mac_audit.checks.firewall.stealth_mode.run_command",
            return_value=CommandResult(
                success=True, stdout="1\n", stderr="", return_code=0,
            ),
        )
        check = StealthModeCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS

    def test_stealth_disabled_returns_warning(self, mocker):
        """Stealth mode disabled (0) produces a WARNING finding."""
        mocker.patch(
            "mac_audit.checks.firewall.stealth_mode.run_command",
            return_value=CommandResult(
                success=True, stdout="0\n", stderr="", return_code=0,
            ),
        )
        check = StealthModeCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.WARNING
        assert result.findings[0].severity == Severity.MEDIUM

    def test_command_failure_returns_error(self, mocker):
        """defaults read failure produces an error."""
        mocker.patch(
            "mac_audit.checks.firewall.stealth_mode.run_command",
            return_value=CommandResult(
                success=False, stdout="", stderr="error", return_code=1,
            ),
        )
        check = StealthModeCheck()
        result = check.run()

        assert result.error

    def test_check_metadata(self):
        """StealthModeCheck class attributes are correctly set."""
        assert StealthModeCheck.check_id == "firewall.stealth_mode"
        assert StealthModeCheck.section == "firewall"
