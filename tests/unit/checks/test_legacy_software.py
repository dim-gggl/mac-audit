"""Tests for mac_audit.checks.applications.legacy_software check.

Verifies that LegacySoftwareCheck correctly identifies 32-bit
or deprecated applications from system_profiler output.
"""

import json

from mac_audit.checks.applications.legacy_software import LegacySoftwareCheck
from mac_audit.core.models import Status
from mac_audit.utils.command import CommandResult


class TestLegacySoftwareCheck:
    """Tests for LegacySoftwareCheck with mocked command output."""

    def test_no_legacy_apps_returns_pass(self, mocker):
        """No legacy software produces a PASS finding."""
        data = {"SPLegacySoftwareDataType": []}
        mocker.patch(
            "mac_audit.checks.applications.legacy_software.run_command",
            return_value=CommandResult(
                success=True, stdout=json.dumps(data), stderr="", return_code=0,
            ),
        )
        check = LegacySoftwareCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS

    def test_legacy_apps_returns_warning(self, mocker):
        """Legacy applications produce a WARNING finding."""
        data = {"SPLegacySoftwareDataType": [
            {"_name": "OldApp32bit"},
            {"_name": "AnotherOld"},
        ]}
        mocker.patch(
            "mac_audit.checks.applications.legacy_software.run_command",
            return_value=CommandResult(
                success=True, stdout=json.dumps(data), stderr="", return_code=0,
            ),
        )
        check = LegacySoftwareCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.WARNING
        assert "2" in result.findings[0].title

    def test_command_failure_returns_pass(self, mocker):
        """system_profiler failure gracefully returns PASS."""
        mocker.patch(
            "mac_audit.checks.applications.legacy_software.run_command",
            return_value=CommandResult(
                success=False, stdout="", stderr="error", return_code=1,
            ),
        )
        check = LegacySoftwareCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS

    def test_check_metadata(self):
        """LegacySoftwareCheck class attributes are correctly set."""
        assert LegacySoftwareCheck.check_id == "applications.legacy_software"
        assert LegacySoftwareCheck.section == "applications"
