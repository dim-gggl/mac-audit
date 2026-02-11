"""Tests for mac_audit.checks.applications.brew_audit check.

Verifies that BrewAuditCheck correctly detects outdated packages
and Homebrew configuration issues.
"""

import json

from mac_audit.checks.applications.brew_audit import BrewAuditCheck
from mac_audit.core.models import Status
from mac_audit.utils.command import CommandResult


class TestBrewAuditCheck:
    """Tests for BrewAuditCheck with mocked command output."""

    def test_brew_not_installed_returns_skipped(self, mocker):
        """Missing Homebrew produces a SKIPPED finding."""
        mocker.patch(
            "mac_audit.checks.applications.brew_audit.run_command",
            return_value=CommandResult(
                success=False, stdout="", stderr="not found", return_code=1,
            ),
        )
        check = BrewAuditCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.SKIPPED

    def test_all_up_to_date_returns_pass(self, mocker):
        """No outdated packages and healthy brew doctor produces PASS."""
        mocker.patch(
            "mac_audit.checks.applications.brew_audit.run_command",
            side_effect=[
                CommandResult(success=True, stdout="/opt/homebrew/bin/brew\n", stderr="", return_code=0),
                CommandResult(success=True, stdout=json.dumps({"formulae": [], "casks": []}), stderr="", return_code=0),
                CommandResult(success=True, stdout="Your system is ready to brew.\n", stderr="", return_code=0),
            ],
        )
        check = BrewAuditCheck()
        result = check.run()

        assert not result.error
        pass_findings = [f for f in result.findings if f.status == Status.PASS]
        assert len(pass_findings) >= 1

    def test_outdated_packages_returns_warning(self, mocker):
        """Outdated packages produce a WARNING finding."""
        data = {"formulae": [{"name": "openssl"}, {"name": "curl"}], "casks": []}
        mocker.patch(
            "mac_audit.checks.applications.brew_audit.run_command",
            side_effect=[
                CommandResult(success=True, stdout="/opt/homebrew/bin/brew\n", stderr="", return_code=0),
                CommandResult(success=True, stdout=json.dumps(data), stderr="", return_code=0),
                CommandResult(success=True, stdout="Your system is ready to brew.\n", stderr="", return_code=0),
            ],
        )
        check = BrewAuditCheck()
        result = check.run()

        assert not result.error
        warn_findings = [f for f in result.findings if f.status == Status.WARNING]
        assert len(warn_findings) >= 1

    def test_check_metadata(self):
        """BrewAuditCheck class attributes are correctly set."""
        assert BrewAuditCheck.check_id == "applications.brew_audit"
        assert BrewAuditCheck.section == "applications"
