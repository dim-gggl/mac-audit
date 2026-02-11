"""Tests for mac_audit.checks.applications.installed_apps check.

Verifies that InstalledAppsCheck correctly parses system_profiler
output to identify unsigned or untrusted applications.
"""

import json

from mac_audit.checks.applications.installed_apps import InstalledAppsCheck
from mac_audit.core.models import Status
from mac_audit.utils.command import CommandResult


class TestInstalledAppsCheck:
    """Tests for InstalledAppsCheck with mocked command output."""

    def test_all_signed_returns_pass(self, mocker):
        """All signed apps produces a PASS finding."""
        data = {"SPApplicationsDataType": [
            {"_name": "Safari", "path": "/Applications/Safari.app",
             "obtained_from": "apple", "signed_by": ["Apple"]},
        ]}
        mocker.patch(
            "mac_audit.checks.applications.installed_apps.run_command",
            return_value=CommandResult(
                success=True, stdout=json.dumps(data), stderr="", return_code=0,
            ),
        )
        check = InstalledAppsCheck()
        result = check.run()

        assert not result.error
        pass_findings = [f for f in result.findings if f.status == Status.PASS]
        assert len(pass_findings) >= 1

    def test_unsigned_app_returns_warning(self, mocker):
        """Unsigned application produces a WARNING finding."""
        data = {"SPApplicationsDataType": [
            {"_name": "Sketchy", "path": "/Applications/Sketchy.app",
             "obtained_from": "unknown", "signed_by": []},
        ]}
        mocker.patch(
            "mac_audit.checks.applications.installed_apps.run_command",
            return_value=CommandResult(
                success=True, stdout=json.dumps(data), stderr="", return_code=0,
            ),
        )
        check = InstalledAppsCheck()
        result = check.run()

        assert not result.error
        warn_findings = [f for f in result.findings if f.status == Status.WARNING]
        assert len(warn_findings) >= 1

    def test_command_failure_returns_error(self, mocker):
        """system_profiler failure produces an error."""
        mocker.patch(
            "mac_audit.checks.applications.installed_apps.run_command",
            return_value=CommandResult(
                success=False, stdout="", stderr="error", return_code=1,
            ),
        )
        check = InstalledAppsCheck()
        result = check.run()

        assert result.error

    def test_check_metadata(self):
        """InstalledAppsCheck class attributes are correctly set."""
        assert InstalledAppsCheck.check_id == "applications.installed_apps"
        assert InstalledAppsCheck.section == "applications"
