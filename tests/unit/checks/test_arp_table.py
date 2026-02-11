"""Tests for mac_audit.checks.network.arp_table check.

Verifies that ArpTableCheck correctly detects duplicate MAC
addresses in the ARP cache, which may indicate ARP spoofing.
"""

from mac_audit.checks.network.arp_table import ArpTableCheck
from mac_audit.core.models import Severity, Status
from mac_audit.utils.command import CommandResult

_ARP_CLEAN = (
    "gateway (192.168.1.1) at aa:bb:cc:dd:ee:01 on en0\n"
    "host1 (192.168.1.10) at aa:bb:cc:dd:ee:02 on en0\n"
)

_ARP_SPOOFED = (
    "gateway (192.168.1.1) at aa:bb:cc:dd:ee:01 on en0\n"
    "attacker (192.168.1.99) at aa:bb:cc:dd:ee:01 on en0\n"
)


class TestArpTableCheck:
    """Tests for ArpTableCheck with mocked command output."""

    def test_clean_arp_returns_pass(self, mocker):
        """Clean ARP table produces a PASS finding."""
        mocker.patch(
            "mac_audit.checks.network.arp_table.run_command",
            return_value=CommandResult(
                success=True, stdout=_ARP_CLEAN, stderr="", return_code=0,
            ),
        )
        check = ArpTableCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS
        assert "clean" in result.findings[0].title.lower()

    def test_duplicate_mac_returns_fail(self, mocker):
        """Duplicate MAC addresses produce a FAIL HIGH finding."""
        mocker.patch(
            "mac_audit.checks.network.arp_table.run_command",
            return_value=CommandResult(
                success=True, stdout=_ARP_SPOOFED, stderr="", return_code=0,
            ),
        )
        check = ArpTableCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.FAIL
        assert result.findings[0].severity == Severity.HIGH

    def test_empty_arp_returns_pass(self, mocker):
        """Empty ARP table produces a PASS finding."""
        mocker.patch(
            "mac_audit.checks.network.arp_table.run_command",
            return_value=CommandResult(
                success=True, stdout="", stderr="", return_code=0,
            ),
        )
        check = ArpTableCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS

    def test_command_failure_returns_error(self, mocker):
        """arp command failure produces an error."""
        mocker.patch(
            "mac_audit.checks.network.arp_table.run_command",
            return_value=CommandResult(
                success=False, stdout="", stderr="error", return_code=1,
            ),
        )
        check = ArpTableCheck()
        result = check.run()

        assert result.error

    def test_check_metadata(self):
        """ArpTableCheck class attributes are correctly set."""
        assert ArpTableCheck.check_id == "network.arp_table"
        assert ArpTableCheck.section == "network"
