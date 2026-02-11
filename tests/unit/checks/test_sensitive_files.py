"""Tests for mac_audit.checks.privacy.sensitive_files check.

Verifies that SensitiveFilesCheck correctly detects world-readable
sensitive directories and files.
"""

from mac_audit.checks.privacy.sensitive_files import SensitiveFilesCheck
from mac_audit.core.models import Severity, Status


class TestSensitiveFilesCheck:
    """Tests for SensitiveFilesCheck with mocked filesystem."""

    def test_no_sensitive_dirs_returns_pass(self, mocker, tmp_path):
        """Missing sensitive directories produces a PASS finding."""
        mocker.patch("pathlib.Path.home", return_value=tmp_path)
        check = SensitiveFilesCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS

    def test_protected_dir_returns_pass(self, mocker, tmp_path):
        """Properly protected directory produces PASS findings."""
        mocker.patch("pathlib.Path.home", return_value=tmp_path)
        ssh_dir = tmp_path / ".ssh"
        ssh_dir.mkdir(mode=0o700)

        check = SensitiveFilesCheck()
        result = check.run()

        assert not result.error
        pass_findings = [f for f in result.findings if f.status == Status.PASS]
        assert len(pass_findings) >= 1

    def test_world_readable_dir_returns_fail(self, mocker, tmp_path):
        """World-readable sensitive directory produces a FAIL finding."""
        mocker.patch("pathlib.Path.home", return_value=tmp_path)
        ssh_dir = tmp_path / ".ssh"
        ssh_dir.mkdir(mode=0o755)

        check = SensitiveFilesCheck()
        result = check.run()

        assert not result.error
        fail_findings = [f for f in result.findings if f.status == Status.FAIL]
        assert len(fail_findings) >= 1

    def test_check_metadata(self):
        """SensitiveFilesCheck class attributes are correctly set."""
        assert SensitiveFilesCheck.check_id == "privacy.sensitive_files"
        assert SensitiveFilesCheck.section == "privacy"
