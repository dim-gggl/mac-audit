"""Tests for mac_audit.checks.network.open_ports check.

Verifies that OpenPortsCheck correctly parses lsof output to
identify unexpected listening ports.
"""

from mac_audit.checks.network.open_ports import OpenPortsCheck
from mac_audit.core.models import Severity, Status
from mac_audit.utils.command import CommandResult

_LSOF_SAFE_ONLY = (
    "COMMAND  PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
    "mDNSResponder 123 _mdnsresponder 11u IPv4 0x1234 0t0 UDP *:5353 (LISTEN)\n"
    "launchd    1 root           7u IPv4 0x5678 0t0 TCP *:22 (LISTEN)\n"
)

_LSOF_UNEXPECTED = (
    "COMMAND  PID USER   FD   TYPE DEVICE SIZE/OFF NODE NAME\n"
    "mDNSResponder 123 _mdnsresponder 11u IPv4 0x1234 0t0 UDP *:5353 (LISTEN)\n"
    "evil_miner 999 user 3u IPv4 0xabcd 0t0 TCP *:4444 (LISTEN)\n"
)


class TestOpenPortsCheck:
    """Tests for OpenPortsCheck with mocked command output."""

    def test_only_safe_processes_returns_pass(self, mocker):
        """Only known safe listeners produces a PASS finding."""
        mocker.patch(
            "mac_audit.checks.network.open_ports.run_command",
            return_value=CommandResult(
                success=True, stdout=_LSOF_SAFE_ONLY, stderr="", return_code=0,
            ),
        )
        check = OpenPortsCheck()
        result = check.run()

        assert not result.error
        pass_findings = [f for f in result.findings if f.status == Status.PASS]
        assert len(pass_findings) >= 1

    def test_unexpected_listener_returns_warning(self, mocker):
        """Unexpected listener produces a WARNING finding."""
        mocker.patch(
            "mac_audit.checks.network.open_ports.run_command",
            return_value=CommandResult(
                success=True, stdout=_LSOF_UNEXPECTED, stderr="", return_code=0,
            ),
        )
        check = OpenPortsCheck()
        result = check.run()

        assert not result.error
        warn_findings = [f for f in result.findings if f.status == Status.WARNING]
        assert len(warn_findings) >= 1

    def test_no_listeners_returns_pass(self, mocker):
        """Empty lsof output produces a PASS finding."""
        mocker.patch(
            "mac_audit.checks.network.open_ports.run_command",
            return_value=CommandResult(
                success=True, stdout="COMMAND PID USER\n", stderr="", return_code=0,
            ),
        )
        check = OpenPortsCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS

    def test_command_failure_returns_error(self, mocker):
        """lsof failure produces a CheckResult with error."""
        mocker.patch(
            "mac_audit.checks.network.open_ports.run_command",
            return_value=CommandResult(
                success=False, stdout="", stderr="permission denied", return_code=1,
            ),
        )
        check = OpenPortsCheck()
        result = check.run()

        assert result.error
        assert not result.findings

    def test_check_metadata(self):
        """OpenPortsCheck class attributes are correctly set."""
        assert OpenPortsCheck.check_id == "network.open_ports"
        assert OpenPortsCheck.section == "network"
        assert OpenPortsCheck.requires_sudo is False
