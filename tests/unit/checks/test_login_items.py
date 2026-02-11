"""Tests for mac_audit.checks.persistence.login_items check.

Verifies that LoginItemsCheck correctly parses osascript output
to list configured login items.
"""

from mac_audit.checks.persistence.login_items import LoginItemsCheck
from mac_audit.core.models import Status
from mac_audit.utils.command import CommandResult


class TestLoginItemsCheck:
    """Tests for LoginItemsCheck with mocked command output."""

    def test_no_login_items_returns_pass(self, mocker):
        """No login items produces a PASS finding."""
        mocker.patch(
            "mac_audit.checks.persistence.login_items.run_command",
            return_value=CommandResult(
                success=True, stdout="", stderr="", return_code=0,
            ),
        )
        check = LoginItemsCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS
        assert "no login" in result.findings[0].title.lower()

    def test_login_items_found_returns_pass(self, mocker):
        """Login items produce an informational PASS finding."""
        mocker.patch(
            "mac_audit.checks.persistence.login_items.run_command",
            return_value=CommandResult(
                success=True, stdout="Docker, Spotify, iTerm\n",
                stderr="", return_code=0,
            ),
        )
        check = LoginItemsCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS
        assert "3" in result.findings[0].title

    def test_command_failure_returns_error(self, mocker):
        """osascript failure produces an error."""
        mocker.patch(
            "mac_audit.checks.persistence.login_items.run_command",
            return_value=CommandResult(
                success=False, stdout="", stderr="error", return_code=1,
            ),
        )
        check = LoginItemsCheck()
        result = check.run()

        assert result.error

    def test_check_metadata(self):
        """LoginItemsCheck class attributes are correctly set."""
        assert LoginItemsCheck.check_id == "persistence.login_items"
        assert LoginItemsCheck.section == "persistence"
