"""Tests for mac_audit.checks.system.screen_lock check.

Verifies that ScreenLockCheck correctly interprets screensaver
preferences to determine password requirement and idle timeout.
"""

from mac_audit.checks.system.screen_lock import ScreenLockCheck
from mac_audit.core.models import Severity, Status
from mac_audit.utils.command import CommandResult


class TestScreenLockCheck:
    """Tests for ScreenLockCheck with mocked command output."""

    def test_password_required_and_short_timeout_pass(self, mocker):
        """Password required + short idle timeout produces PASS findings."""
        mocker.patch(
            "mac_audit.checks.system.screen_lock.run_command",
            side_effect=[
                CommandResult(success=True, stdout="1\n", stderr="", return_code=0),
                CommandResult(success=True, stdout="120\n", stderr="", return_code=0),
            ],
        )
        check = ScreenLockCheck()
        result = check.run()

        assert not result.error
        pass_findings = [f for f in result.findings if f.status == Status.PASS]
        assert len(pass_findings) >= 1

    def test_no_password_required_returns_fail(self, mocker):
        """No password after screensaver produces a FAIL finding."""
        mocker.patch(
            "mac_audit.checks.system.screen_lock.run_command",
            side_effect=[
                CommandResult(success=True, stdout="0\n", stderr="", return_code=0),
                CommandResult(success=True, stdout="120\n", stderr="", return_code=0),
            ],
        )
        check = ScreenLockCheck()
        result = check.run()

        assert not result.error
        fail_findings = [f for f in result.findings if f.status == Status.FAIL]
        assert len(fail_findings) >= 1
        assert fail_findings[0].severity == Severity.HIGH

    def test_long_idle_timeout_returns_warning(self, mocker):
        """Idle timeout above threshold produces a WARNING finding."""
        mocker.patch(
            "mac_audit.checks.system.screen_lock.run_command",
            side_effect=[
                CommandResult(success=True, stdout="1\n", stderr="", return_code=0),
                CommandResult(success=True, stdout="600\n", stderr="", return_code=0),
            ],
        )
        check = ScreenLockCheck()
        result = check.run()

        assert not result.error
        warn_findings = [f for f in result.findings if f.status == Status.WARNING]
        assert len(warn_findings) >= 1

    def test_check_metadata(self):
        """ScreenLockCheck class attributes are correctly set."""
        assert ScreenLockCheck.check_id == "system.screen_lock"
        assert ScreenLockCheck.section == "system"
        assert ScreenLockCheck.requires_sudo is False
