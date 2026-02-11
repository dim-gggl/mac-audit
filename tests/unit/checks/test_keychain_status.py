"""Tests for mac_audit.checks.privacy.keychain_status check.

Verifies that KeychainStatusCheck correctly evaluates keychain
lock timeout and lock-on-sleep settings.
"""

from mac_audit.checks.privacy.keychain_status import KeychainStatusCheck
from mac_audit.core.models import Status
from mac_audit.utils.command import CommandResult


class TestKeychainStatusCheck:
    """Tests for KeychainStatusCheck with mocked command output."""

    def test_good_keychain_returns_pass(self, mocker):
        """Proper timeout and lock-on-sleep produces PASS findings."""
        mocker.patch(
            "mac_audit.checks.privacy.keychain_status.run_command",
            side_effect=[
                CommandResult(
                    success=True,
                    stdout='    "/Users/test/Library/Keychains/login.keychain-db"\n',
                    stderr="", return_code=0,
                ),
                CommandResult(
                    success=True, stdout="",
                    stderr="Keychain login.keychain-db timeout=3600s lock-on-sleep\n",
                    return_code=0,
                ),
                CommandResult(
                    success=True,
                    stdout='"/Users/test/Library/Keychains/login.keychain-db"\n',
                    stderr="", return_code=0,
                ),
            ],
        )
        check = KeychainStatusCheck()
        result = check.run()

        assert not result.error
        pass_findings = [f for f in result.findings if f.status == Status.PASS]
        assert len(pass_findings) >= 1

    def test_no_timeout_returns_warning(self, mocker):
        """Missing timeout produces a WARNING finding."""
        mocker.patch(
            "mac_audit.checks.privacy.keychain_status.run_command",
            side_effect=[
                CommandResult(
                    success=True,
                    stdout='    "/Users/test/Library/Keychains/login.keychain-db"\n',
                    stderr="", return_code=0,
                ),
                CommandResult(
                    success=True, stdout="",
                    stderr="Keychain login.keychain-db no-timeout\n",
                    return_code=0,
                ),
                CommandResult(
                    success=True,
                    stdout='"/Users/test/Library/Keychains/login.keychain-db"\n',
                    stderr="", return_code=0,
                ),
            ],
        )
        check = KeychainStatusCheck()
        result = check.run()

        assert not result.error
        warn_findings = [f for f in result.findings if f.status == Status.WARNING]
        assert len(warn_findings) >= 1

    def test_check_metadata(self):
        """KeychainStatusCheck class attributes are correctly set."""
        assert KeychainStatusCheck.check_id == "privacy.keychain_status"
        assert KeychainStatusCheck.section == "privacy"
