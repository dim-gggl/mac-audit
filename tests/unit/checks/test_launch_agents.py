"""Tests for mac_audit.checks.persistence.launch_agents check.

Verifies that LaunchAgentsCheck correctly identifies non-Apple
and suspicious launch agents.
"""

from mac_audit.checks.persistence.launch_agents import LaunchAgentsCheck
from mac_audit.core.models import Severity, Status


class TestLaunchAgentsCheck:
    """Tests for LaunchAgentsCheck with mocked filesystem."""

    def test_no_non_apple_agents_returns_pass(self, mocker, tmp_path):
        """Only Apple agents produces a PASS finding."""
        mocker.patch("pathlib.Path.home", return_value=tmp_path)
        agents_dir = tmp_path / "Library" / "LaunchAgents"
        agents_dir.mkdir(parents=True)

        mocker.patch(
            "mac_audit.checks.persistence.launch_agents.read_plist",
            return_value={"Label": "com.apple.something"},
        )
        plist = agents_dir / "com.apple.something.plist"
        plist.write_text("<plist></plist>")

        check = LaunchAgentsCheck()
        result = check.run()

        assert not result.error
        pass_findings = [f for f in result.findings if f.status == Status.PASS]
        assert len(pass_findings) >= 1

    def test_suspicious_agent_returns_fail(self, mocker, tmp_path):
        """Suspicious agent path produces a FAIL finding."""
        mocker.patch("pathlib.Path.home", return_value=tmp_path)
        agents_dir = tmp_path / "Library" / "LaunchAgents"
        agents_dir.mkdir(parents=True)

        mocker.patch(
            "mac_audit.checks.persistence.launch_agents.read_plist",
            return_value={
                "Label": "com.evil.miner",
                "ProgramArguments": ["/tmp/evil_binary"],
            },
        )
        plist = agents_dir / "com.evil.miner.plist"
        plist.write_text("<plist></plist>")

        check = LaunchAgentsCheck()
        result = check.run()

        assert not result.error
        fail_findings = [f for f in result.findings if f.status == Status.FAIL]
        assert len(fail_findings) >= 1

    def test_check_metadata(self):
        """LaunchAgentsCheck class attributes are correctly set."""
        assert LaunchAgentsCheck.check_id == "persistence.launch_agents"
        assert LaunchAgentsCheck.section == "persistence"
