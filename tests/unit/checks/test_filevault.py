"""Tests for mac_audit.checks.system.filevault FileVault check.

Verifies that the FileVaultCheck correctly interprets fdesetup output
to determine whether FileVault disk encryption is active or inactive.
"""

from mac_audit.checks.system.filevault import FileVaultCheck
from mac_audit.core.models import Severity, Status
from mac_audit.utils.command import CommandResult


class TestFileVaultCheck:
    """Tests for FileVaultCheck with mocked command output."""

    def test_filevault_on_returns_pass(self, mocker):
        """FileVault enabled output produces a PASS finding."""
        mocker.patch(
            "mac_audit.checks.system.filevault.run_command",
            return_value=CommandResult(
                success=True,
                stdout="FileVault is On.",
                stderr="",
                return_code=0,
            ),
        )
        check = FileVaultCheck()
        result = check.run()

        assert not result.error
        assert len(result.findings) == 1

        finding = result.findings[0]
        assert finding.status == Status.PASS
        assert finding.severity == Severity.INFO
        assert "enabled" in finding.title.lower()

    def test_filevault_off_returns_fail(self, mocker):
        """FileVault disabled output produces a FAIL finding with CRITICAL severity."""
        mocker.patch(
            "mac_audit.checks.system.filevault.run_command",
            return_value=CommandResult(
                success=True,
                stdout="FileVault is Off.",
                stderr="",
                return_code=0,
            ),
        )
        check = FileVaultCheck()
        result = check.run()

        assert not result.error
        assert len(result.findings) == 1

        finding = result.findings[0]
        assert finding.status == Status.FAIL
        assert finding.severity == Severity.CRITICAL
        assert "disabled" in finding.title.lower()
        assert finding.recommendation
        assert finding.requires_sudo is True

    def test_filevault_command_fails(self, mocker):
        """Command failure produces a CheckResult with an error message."""
        mocker.patch(
            "mac_audit.checks.system.filevault.run_command",
            return_value=CommandResult(
                success=False,
                stdout="",
                stderr="fdesetup: permission denied",
                return_code=1,
            ),
        )
        check = FileVaultCheck()
        result = check.run()

        assert result.error
        assert "Failed to query FileVault status" in result.error
        assert not result.findings

    def test_check_metadata(self):
        """FileVaultCheck class attributes are correctly set."""
        assert FileVaultCheck.check_id == "system.filevault"
        assert FileVaultCheck.section == "system"
        assert FileVaultCheck.requires_sudo is False
