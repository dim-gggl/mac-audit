"""Tests for mac_audit.checks.system.gatekeeper Gatekeeper check.

Verifies that the GatekeeperCheck correctly interprets spctl output
to determine whether Gatekeeper app execution policy is enabled or
disabled.
"""

from mac_audit.checks.system.gatekeeper import GatekeeperCheck
from mac_audit.core.models import Severity, Status
from mac_audit.utils.command import CommandResult


class TestGatekeeperCheck:
    """Tests for GatekeeperCheck with mocked command output."""

    def test_gatekeeper_enabled_returns_pass(self, mocker):
        """Gatekeeper enabled output produces a PASS finding."""
        mocker.patch(
            "mac_audit.checks.system.gatekeeper.run_command",
            return_value=CommandResult(
                success=True,
                stdout="assessments enabled",
                stderr="",
                return_code=0,
            ),
        )
        check = GatekeeperCheck()
        result = check.run()

        assert not result.error
        assert len(result.findings) == 1

        finding = result.findings[0]
        assert finding.status == Status.PASS
        assert finding.severity == Severity.INFO
        assert "enabled" in finding.title.lower()

    def test_gatekeeper_disabled_returns_fail(self, mocker):
        """Gatekeeper disabled output produces a FAIL finding with HIGH severity."""
        mocker.patch(
            "mac_audit.checks.system.gatekeeper.run_command",
            return_value=CommandResult(
                success=False,
                stdout="",
                stderr="assessments disabled",
                return_code=1,
            ),
        )
        check = GatekeeperCheck()
        result = check.run()

        assert not result.error
        assert len(result.findings) == 1

        finding = result.findings[0]
        assert finding.status == Status.FAIL
        assert finding.severity == Severity.HIGH
        assert "disabled" in finding.title.lower()
        assert finding.recommendation
        assert finding.requires_sudo is True

    def test_gatekeeper_command_error(self, mocker):
        """Complete command failure produces a CheckResult with an error."""
        mocker.patch(
            "mac_audit.checks.system.gatekeeper.run_command",
            return_value=CommandResult(
                success=False,
                stdout="",
                stderr="spctl: command not found",
                return_code=127,
            ),
        )
        check = GatekeeperCheck()
        result = check.run()

        assert result.error
        assert "Failed to query Gatekeeper status" in result.error
        assert not result.findings

    def test_gatekeeper_enabled_via_stderr(self, mocker):
        """Gatekeeper enabled output on stderr still produces PASS."""
        mocker.patch(
            "mac_audit.checks.system.gatekeeper.run_command",
            return_value=CommandResult(
                success=True,
                stdout="",
                stderr="assessments enabled",
                return_code=0,
            ),
        )
        check = GatekeeperCheck()
        result = check.run()

        assert not result.error
        assert len(result.findings) == 1
        assert result.findings[0].status == Status.PASS

    def test_check_metadata(self):
        """GatekeeperCheck class attributes are correctly set."""
        assert GatekeeperCheck.check_id == "system.gatekeeper"
        assert GatekeeperCheck.section == "system"
        assert GatekeeperCheck.requires_sudo is False
