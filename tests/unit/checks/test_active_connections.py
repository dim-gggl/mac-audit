"""Tests for mac_audit.checks.network.active_connections check.

Verifies that ActiveConnectionsCheck correctly parses lsof output
to enumerate established TCP connections.
"""

from mac_audit.checks.network.active_connections import ActiveConnectionsCheck
from mac_audit.core.models import Status
from mac_audit.utils.command import CommandResult

_LSOF_ESTABLISHED = (
    "COMMAND  PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
    "Safari   500 user  10u  IPv4 0x1234 0t0 TCP 192.168.1.10:54321->17.253.1.1:443 (ESTABLISHED)\n"
    "Slack    600 user  15u  IPv4 0x5678 0t0 TCP 192.168.1.10:54322->35.190.1.1:443 (ESTABLISHED)\n"
)


class TestActiveConnectionsCheck:
    """Tests for ActiveConnectionsCheck with mocked command output."""

    def test_established_connections_returns_pass(self, mocker):
        """Active connections are reported as PASS with INFO severity."""
        mocker.patch(
            "mac_audit.checks.network.active_connections.run_command",
            return_value=CommandResult(
                success=True, stdout=_LSOF_ESTABLISHED, stderr="", return_code=0,
            ),
        )
        check = ActiveConnectionsCheck()
        result = check.run()

        assert not result.error
        assert len(result.findings) >= 1
        assert result.findings[0].status == Status.PASS
        assert "2" in result.findings[0].title

    def test_no_connections_returns_pass(self, mocker):
        """No established connections produces a PASS finding."""
        mocker.patch(
            "mac_audit.checks.network.active_connections.run_command",
            return_value=CommandResult(
                success=True, stdout="COMMAND PID USER\n", stderr="", return_code=0,
            ),
        )
        check = ActiveConnectionsCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS
        assert "no active" in result.findings[0].title.lower()

    def test_command_failure_returns_error(self, mocker):
        """lsof failure produces an error."""
        mocker.patch(
            "mac_audit.checks.network.active_connections.run_command",
            return_value=CommandResult(
                success=False, stdout="", stderr="error", return_code=1,
            ),
        )
        check = ActiveConnectionsCheck()
        result = check.run()

        assert result.error

    def test_check_metadata(self):
        """ActiveConnectionsCheck class attributes are correctly set."""
        assert ActiveConnectionsCheck.check_id == "network.active_connections"
        assert ActiveConnectionsCheck.section == "network"
