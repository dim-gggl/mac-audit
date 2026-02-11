"""Tests for mac_audit.checks.network.dns_config check.

Verifies that DnsConfigCheck correctly identifies secure versus
ISP-default DNS configurations.
"""

from mac_audit.checks.network.dns_config import DnsConfigCheck
from mac_audit.core.models import Status
from mac_audit.utils.command import CommandResult


class TestDnsConfigCheck:
    """Tests for DnsConfigCheck with mocked command output."""

    def test_secure_dns_returns_pass(self, mocker):
        """Cloudflare DNS servers produce a PASS finding."""
        mocker.patch(
            "mac_audit.checks.network.dns_config.run_command",
            side_effect=[
                CommandResult(success=True, stdout="1.1.1.1\n1.0.0.1\n", stderr="", return_code=0),
                CommandResult(success=True, stdout="nameserver[0] : 1.1.1.1\n", stderr="", return_code=0),
            ],
        )
        check = DnsConfigCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS
        assert "secure" in result.findings[0].title.lower()

    def test_no_dns_returns_warning(self, mocker):
        """No DNS servers detected produces a WARNING finding."""
        mocker.patch(
            "mac_audit.checks.network.dns_config.run_command",
            side_effect=[
                CommandResult(success=True, stdout="There aren't any DNS Servers set on Wi-Fi.\n", stderr="", return_code=0),
                CommandResult(success=True, stdout="", stderr="", return_code=0),
            ],
        )
        check = DnsConfigCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.WARNING

    def test_isp_dns_returns_warning(self, mocker):
        """Non-secure DNS produces a WARNING finding."""
        mocker.patch(
            "mac_audit.checks.network.dns_config.run_command",
            side_effect=[
                CommandResult(success=True, stdout="192.168.1.1\n", stderr="", return_code=0),
                CommandResult(success=True, stdout="", stderr="", return_code=0),
            ],
        )
        check = DnsConfigCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.WARNING

    def test_check_metadata(self):
        """DnsConfigCheck class attributes are correctly set."""
        assert DnsConfigCheck.check_id == "network.dns_config"
        assert DnsConfigCheck.section == "network"
