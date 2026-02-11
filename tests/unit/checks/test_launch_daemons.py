"""Tests for mac_audit.checks.persistence.launch_daemons check.

Verifies that LaunchDaemonsCheck correctly identifies non-Apple
and suspicious launch daemons in /Library/LaunchDaemons.
"""

from pathlib import Path
from unittest.mock import patch

from mac_audit.checks.persistence.launch_daemons import LaunchDaemonsCheck
from mac_audit.core.models import Severity, Status


class TestLaunchDaemonsCheck:
    """Tests for LaunchDaemonsCheck with mocked filesystem."""

    def test_no_daemons_dir_returns_pass(self, mocker, tmp_path):
        """Missing LaunchDaemons directory produces a PASS finding."""
        mocker.patch(
            "mac_audit.checks.persistence.launch_daemons.Path",
            side_effect=lambda x: tmp_path / "nonexistent" if x == "/Library/LaunchDaemons" else Path(x),
        )
        check = LaunchDaemonsCheck()
        result = check.run()

        assert not result.error
        pass_findings = [f for f in result.findings if f.status == Status.PASS]
        assert len(pass_findings) >= 1

    def test_check_metadata(self):
        """LaunchDaemonsCheck class attributes are correctly set."""
        assert LaunchDaemonsCheck.check_id == "persistence.launch_daemons"
        assert LaunchDaemonsCheck.section == "persistence"
