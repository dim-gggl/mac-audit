"""Tests for mac_audit.checks.system.remote_access check.

Verifies that RemoteAccessCheck correctly detects enabled remote
access services (SSH, Screen Sharing, Remote Management).
"""

from mac_audit.checks.system.remote_access import RemoteAccessCheck
from mac_audit.core.models import Severity, Status
from mac_audit.utils.command import CommandResult


class TestRemoteAccessCheck:
    """Tests for RemoteAccessCheck with mocked command output."""

    def test_no_services_enabled_returns_pass(self, mocker):
        """All remote services disabled produces a PASS finding."""
        mocker.patch(
            "mac_audit.checks.system.remote_access.run_command",
            return_value=CommandResult(
                success=True, stdout="Remote Login: Off\n", stderr="",
                return_code=0,
            ),
        )
        check = RemoteAccessCheck()
        result = check.run()

        assert not result.error
        pass_findings = [f for f in result.findings if f.status == Status.PASS]
        assert len(pass_findings) >= 1
        assert any("no remote" in f.title.lower() for f in pass_findings)

    def test_ssh_enabled_returns_warning(self, mocker):
        """SSH enabled produces a WARNING finding."""
        mocker.patch(
            "mac_audit.checks.system.remote_access.run_command",
            side_effect=[
                CommandResult(
                    success=True, stdout="Remote Login: On\n", stderr="",
                    return_code=0,
                ),
                CommandResult(
                    success=False, stdout="", stderr="not found",
                    return_code=1,
                ),
                CommandResult(
                    success=False, stdout="", stderr="not found",
                    return_code=1,
                ),
            ],
        )
        check = RemoteAccessCheck()
        result = check.run()

        assert not result.error
        warn_findings = [f for f in result.findings if f.status == Status.WARNING]
        assert len(warn_findings) >= 1

    def test_check_metadata(self):
        """RemoteAccessCheck class attributes are correctly set."""
        assert RemoteAccessCheck.check_id == "system.remote_access"
        assert RemoteAccessCheck.section == "system"
        assert RemoteAccessCheck.requires_sudo is False
