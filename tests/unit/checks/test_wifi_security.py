"""Tests for mac_audit.checks.network.wifi_security check.

Verifies that WifiSecurityCheck correctly evaluates the current
Wi-Fi connection's encryption strength.
"""

from mac_audit.checks.network.wifi_security import WifiSecurityCheck
from mac_audit.core.models import Severity, Status
from mac_audit.utils.command import CommandResult


class TestWifiSecurityCheck:
    """Tests for WifiSecurityCheck with mocked command output."""

    def test_wpa3_returns_pass(self, mocker):
        """WPA3 encryption produces a PASS finding."""
        mocker.patch(
            "mac_audit.checks.network.wifi_security.run_command",
            side_effect=[
                CommandResult(success=True, stdout="IP address: 192.168.1.10\nRouter: 192.168.1.1\n", stderr="", return_code=0),
                CommandResult(success=True, stdout="           link auth: WPA3 Personal\n", stderr="", return_code=0),
            ],
        )
        check = WifiSecurityCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS
        assert "strong" in result.findings[0].title.lower()

    def test_open_network_returns_fail(self, mocker):
        """Open Wi-Fi produces a FAIL CRITICAL finding."""
        mocker.patch(
            "mac_audit.checks.network.wifi_security.run_command",
            side_effect=[
                CommandResult(success=True, stdout="IP address: 192.168.1.10\n", stderr="", return_code=0),
                CommandResult(success=True, stdout="           link auth: none\n", stderr="", return_code=0),
            ],
        )
        check = WifiSecurityCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.FAIL
        assert result.findings[0].severity == Severity.CRITICAL

    def test_not_connected_returns_pass(self, mocker):
        """No Wi-Fi connection produces a PASS finding."""
        mocker.patch(
            "mac_audit.checks.network.wifi_security.run_command",
            side_effect=[
                CommandResult(success=True, stdout="IP address: none\n", stderr="", return_code=0),
            ],
        )
        check = WifiSecurityCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS

    def test_command_failure_returns_error(self, mocker):
        """networksetup failure produces an error."""
        mocker.patch(
            "mac_audit.checks.network.wifi_security.run_command",
            return_value=CommandResult(
                success=False, stdout="", stderr="error", return_code=1,
            ),
        )
        check = WifiSecurityCheck()
        result = check.run()

        assert result.error

    def test_check_metadata(self):
        """WifiSecurityCheck class attributes are correctly set."""
        assert WifiSecurityCheck.check_id == "network.wifi_security"
        assert WifiSecurityCheck.section == "network"
