"""Tests for mac_audit.checks.network.vpn_status check.

Verifies that VpnStatusCheck correctly parses scutil VPN config
output and reports connection status.
"""

from mac_audit.checks.network.vpn_status import VpnStatusCheck
from mac_audit.core.models import Status
from mac_audit.utils.command import CommandResult

_VPN_CONNECTED = (
    '* (Connected)      ABCD-1234 IPSec    "Work VPN"\n'
    '* (Disconnected)   EFGH-5678 IKEv2    "Personal VPN"\n'
)

_VPN_NONE = ""


class TestVpnStatusCheck:
    """Tests for VpnStatusCheck with mocked command output."""

    def test_vpn_connected_returns_pass(self, mocker):
        """Connected VPN produces a PASS finding."""
        mocker.patch(
            "mac_audit.checks.network.vpn_status.run_command",
            return_value=CommandResult(
                success=True, stdout=_VPN_CONNECTED, stderr="", return_code=0,
            ),
        )
        check = VpnStatusCheck()
        result = check.run()

        assert not result.error
        assert any("connected" in f.title.lower() for f in result.findings)

    def test_no_vpn_configured_returns_pass(self, mocker):
        """No VPN profiles produces a PASS with recommendation."""
        mocker.patch(
            "mac_audit.checks.network.vpn_status.run_command",
            return_value=CommandResult(
                success=True, stdout=_VPN_NONE, stderr="", return_code=0,
            ),
        )
        check = VpnStatusCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS
        assert "no vpn" in result.findings[0].title.lower()

    def test_command_failure_returns_error(self, mocker):
        """scutil failure produces an error."""
        mocker.patch(
            "mac_audit.checks.network.vpn_status.run_command",
            return_value=CommandResult(
                success=False, stdout="", stderr="error", return_code=1,
            ),
        )
        check = VpnStatusCheck()
        result = check.run()

        assert result.error

    def test_check_metadata(self):
        """VpnStatusCheck class attributes are correctly set."""
        assert VpnStatusCheck.check_id == "network.vpn_status"
        assert VpnStatusCheck.section == "network"
