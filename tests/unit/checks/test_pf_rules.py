"""Tests for mac_audit.checks.firewall.pf_rules check.

Verifies that PfRulesCheck correctly reports PF status and rule
count from pfctl output.
"""

from mac_audit.checks.firewall.pf_rules import PfRulesCheck
from mac_audit.core.models import Status
from mac_audit.utils.command import CommandResult


class TestPfRulesCheck:
    """Tests for PfRulesCheck with mocked command output."""

    def test_pf_enabled_with_rules_returns_pass(self, mocker):
        """PF enabled with rules produces a PASS finding."""
        mocker.patch(
            "mac_audit.checks.firewall.pf_rules.run_command",
            side_effect=[
                CommandResult(success=True, stdout="Status: Enabled\n", stderr="", return_code=0),
                CommandResult(success=True, stdout="scrub-anchor\nblock drop all\npass on lo0\n", stderr="", return_code=0),
            ],
        )
        check = PfRulesCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS
        assert "3" in result.findings[0].title

    def test_pf_disabled_returns_warning(self, mocker):
        """PF disabled produces a WARNING finding."""
        mocker.patch(
            "mac_audit.checks.firewall.pf_rules.run_command",
            side_effect=[
                CommandResult(success=True, stdout="Status: Disabled\n", stderr="", return_code=0),
                CommandResult(success=True, stdout="", stderr="", return_code=0),
            ],
        )
        check = PfRulesCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.WARNING

    def test_pfctl_failure_returns_error(self, mocker):
        """pfctl failure produces an error."""
        mocker.patch(
            "mac_audit.checks.firewall.pf_rules.run_command",
            side_effect=[
                CommandResult(success=False, stdout="", stderr="error", return_code=1),
                CommandResult(success=False, stdout="", stderr="error", return_code=1),
            ],
        )
        check = PfRulesCheck()
        result = check.run()

        assert result.error

    def test_check_metadata(self):
        """PfRulesCheck class attributes are correctly set."""
        assert PfRulesCheck.check_id == "firewall.pf_rules"
        assert PfRulesCheck.section == "firewall"
        assert PfRulesCheck.requires_sudo is True
