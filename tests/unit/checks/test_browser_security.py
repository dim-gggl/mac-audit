"""Tests for mac_audit.checks.privacy.browser_security check.

Verifies that BrowserSecurityCheck correctly reads Safari
security preferences and flags insecure configurations.
"""

from mac_audit.checks.privacy.browser_security import BrowserSecurityCheck
from mac_audit.core.models import Severity, Status
from mac_audit.utils.command import CommandResult


class TestBrowserSecurityCheck:
    """Tests for BrowserSecurityCheck with mocked command output."""

    def test_all_secure_returns_pass(self, mocker):
        """All Safari security settings enabled produces PASS findings."""
        mocker.patch(
            "mac_audit.checks.privacy.browser_security.run_command",
            return_value=CommandResult(
                success=True, stdout="1\n", stderr="", return_code=0,
            ),
        )
        check = BrowserSecurityCheck()
        result = check.run()

        assert not result.error
        pass_findings = [f for f in result.findings if f.status == Status.PASS]
        assert len(pass_findings) >= 2

    def test_autofill_enabled_returns_warning(self, mocker):
        """Password autofill enabled produces a WARNING finding."""
        call_count = {"n": 0}

        def side_effect(cmd, *args, **kwargs):
            call_count["n"] += 1
            if "AutoFillPasswords" in cmd:
                return CommandResult(success=True, stdout="1\n", stderr="", return_code=0)
            return CommandResult(success=True, stdout="0\n", stderr="", return_code=0)

        mocker.patch(
            "mac_audit.checks.privacy.browser_security.run_command",
            side_effect=side_effect,
        )
        check = BrowserSecurityCheck()
        result = check.run()

        assert not result.error
        warn_findings = [f for f in result.findings if f.status == Status.WARNING]
        assert len(warn_findings) >= 1

    def test_fraud_warnings_disabled_returns_fail(self, mocker):
        """Fraud warnings disabled produces a FAIL finding."""
        call_count = {"n": 0}

        def side_effect(cmd, *args, **kwargs):
            if "WarnAboutFraudulentWebsites" in cmd:
                return CommandResult(success=True, stdout="0\n", stderr="", return_code=0)
            return CommandResult(success=True, stdout="1\n", stderr="", return_code=0)

        mocker.patch(
            "mac_audit.checks.privacy.browser_security.run_command",
            side_effect=side_effect,
        )
        check = BrowserSecurityCheck()
        result = check.run()

        assert not result.error
        fail_findings = [f for f in result.findings if f.status == Status.FAIL]
        assert len(fail_findings) >= 1

    def test_check_metadata(self):
        """BrowserSecurityCheck class attributes are correctly set."""
        assert BrowserSecurityCheck.check_id == "privacy.browser_security"
        assert BrowserSecurityCheck.section == "privacy"
