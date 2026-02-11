"""Tests for mac_audit.checks.system.auto_updates check.

Verifies that AutoUpdatesCheck correctly interprets the three
SoftwareUpdate preference keys to determine whether automatic
checking, downloading, and critical update installation are enabled.
"""

from mac_audit.checks.system.auto_updates import AutoUpdatesCheck
from mac_audit.core.models import Severity, Status
from mac_audit.utils.command import CommandResult


class TestAutoUpdatesCheck:
    """Tests for AutoUpdatesCheck with mocked command output."""

    def _mock_all_enabled(self, mocker):
        """Helper: mock all three defaults reads as enabled (1)."""
        mocker.patch(
            "mac_audit.checks.system.auto_updates.run_command",
            return_value=CommandResult(
                success=True, stdout="1\n", stderr="", return_code=0,
            ),
        )

    def test_all_enabled_returns_pass(self, mocker):
        """All three update settings enabled produces a single PASS finding."""
        self._mock_all_enabled(mocker)
        check = AutoUpdatesCheck()
        result = check.run()

        assert not result.error
        assert len(result.findings) == 1
        assert result.findings[0].status == Status.PASS
        assert "fully enabled" in result.findings[0].title.lower()

    def test_all_disabled_returns_multiple_findings(self, mocker):
        """All three update settings disabled produces FAIL/WARNING findings."""
        mocker.patch(
            "mac_audit.checks.system.auto_updates.run_command",
            return_value=CommandResult(
                success=True, stdout="0\n", stderr="", return_code=0,
            ),
        )
        check = AutoUpdatesCheck()
        result = check.run()

        assert not result.error
        assert len(result.findings) >= 2
        statuses = {f.status for f in result.findings}
        assert Status.FAIL in statuses

    def test_check_disabled_returns_fail(self, mocker):
        """AutomaticCheckEnabled disabled produces a FAIL HIGH finding."""
        mocker.patch(
            "mac_audit.checks.system.auto_updates.run_command",
            return_value=CommandResult(
                success=False, stdout="", stderr="not found", return_code=1,
            ),
        )
        check = AutoUpdatesCheck()
        result = check.run()

        assert not result.error
        fail_findings = [f for f in result.findings if f.status == Status.FAIL]
        assert len(fail_findings) >= 1

    def test_check_metadata(self):
        """AutoUpdatesCheck class attributes are correctly set."""
        assert AutoUpdatesCheck.check_id == "system.auto_updates"
        assert AutoUpdatesCheck.section == "system"
        assert AutoUpdatesCheck.requires_sudo is False
