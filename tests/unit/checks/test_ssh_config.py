"""Tests for mac_audit.checks.privacy.ssh_config check.

Verifies that SshConfigCheck correctly evaluates SSH directory
permissions, key permissions, and agent forwarding settings.
"""

import stat
from pathlib import Path

from mac_audit.checks.privacy.ssh_config import SshConfigCheck
from mac_audit.core.models import Severity, Status


class TestSshConfigCheck:
    """Tests for SshConfigCheck with mocked filesystem."""

    def test_no_ssh_dir_returns_pass(self, mocker, tmp_path):
        """Missing ~/.ssh produces a PASS finding."""
        mocker.patch("pathlib.Path.home", return_value=tmp_path)
        check = SshConfigCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS
        assert "no ssh" in result.findings[0].title.lower()

    def test_correct_permissions_returns_pass(self, mocker, tmp_path):
        """Correct SSH directory permissions produces PASS findings."""
        mocker.patch("pathlib.Path.home", return_value=tmp_path)
        ssh_dir = tmp_path / ".ssh"
        ssh_dir.mkdir(mode=0o700)
        key = ssh_dir / "id_ed25519"
        key.write_text("-----BEGIN OPENSSH PRIVATE KEY-----\n")
        key.chmod(0o600)

        check = SshConfigCheck()
        result = check.run()

        assert not result.error
        pass_findings = [f for f in result.findings if f.status == Status.PASS]
        assert len(pass_findings) >= 1

    def test_open_dir_permissions_returns_fail(self, mocker, tmp_path):
        """World-readable ~/.ssh produces a FAIL CRITICAL finding."""
        mocker.patch("pathlib.Path.home", return_value=tmp_path)
        ssh_dir = tmp_path / ".ssh"
        ssh_dir.mkdir(mode=0o755)

        check = SshConfigCheck()
        result = check.run()

        assert not result.error
        fail_findings = [f for f in result.findings if f.status == Status.FAIL]
        assert len(fail_findings) >= 1
        assert fail_findings[0].severity == Severity.CRITICAL

    def test_check_metadata(self):
        """SshConfigCheck class attributes are correctly set."""
        assert SshConfigCheck.check_id == "privacy.ssh_config"
        assert SshConfigCheck.section == "privacy"
