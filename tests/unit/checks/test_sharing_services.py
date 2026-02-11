"""Tests for mac_audit.checks.network.sharing_services check.

Verifies that SharingServicesCheck correctly detects enabled
macOS sharing services.
"""

from mac_audit.checks.network.sharing_services import SharingServicesCheck
from mac_audit.core.models import Status
from mac_audit.utils.command import CommandResult


class TestSharingServicesCheck:
    """Tests for SharingServicesCheck with mocked command output."""

    def test_all_disabled_returns_pass(self, mocker):
        """All sharing services disabled produces a single PASS finding."""
        mocker.patch(
            "mac_audit.checks.network.sharing_services.run_command",
            return_value=CommandResult(
                success=False, stdout="", stderr="not found", return_code=1,
            ),
        )
        check = SharingServicesCheck()
        result = check.run()

        assert not result.error
        pass_findings = [f for f in result.findings if f.status == Status.PASS]
        assert len(pass_findings) >= 1

    def test_ssh_enabled_returns_warning(self, mocker):
        """Remote Login enabled produces a WARNING finding."""
        call_count = {"n": 0}
        original_return = CommandResult(
            success=False, stdout="", stderr="not found", return_code=1,
        )
        ssh_return = CommandResult(
            success=True, stdout="Remote Login: On\n", stderr="", return_code=0,
        )

        def side_effect(cmd, *args, **kwargs):
            call_count["n"] += 1
            if "systemsetup" in cmd and "-getremotelogin" in cmd:
                return ssh_return
            return original_return

        mocker.patch(
            "mac_audit.checks.network.sharing_services.run_command",
            side_effect=side_effect,
        )
        check = SharingServicesCheck()
        result = check.run()

        assert not result.error
        warn_findings = [f for f in result.findings if f.status == Status.WARNING]
        assert len(warn_findings) >= 1

    def test_check_metadata(self):
        """SharingServicesCheck class attributes are correctly set."""
        assert SharingServicesCheck.check_id == "network.sharing_services"
        assert SharingServicesCheck.section == "network"
