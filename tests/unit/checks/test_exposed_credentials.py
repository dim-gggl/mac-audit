"""Tests for mac_audit.checks.privacy.exposed_credentials check.

Verifies that ExposedCredentialsCheck correctly scans for
credential files in common home directory locations.
"""

from pathlib import Path
from unittest.mock import patch

from mac_audit.checks.privacy.exposed_credentials import ExposedCredentialsCheck
from mac_audit.core.models import Severity, Status


class TestExposedCredentialsCheck:
    """Tests for ExposedCredentialsCheck with mocked filesystem."""

    def test_no_credential_files_returns_pass(self, mocker, tmp_path):
        """No credential files produces a PASS finding."""
        mocker.patch("pathlib.Path.home", return_value=tmp_path)
        check = ExposedCredentialsCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS

    def test_netrc_found_returns_fail(self, mocker, tmp_path):
        """Found .netrc produces a FAIL HIGH finding."""
        mocker.patch("pathlib.Path.home", return_value=tmp_path)
        (tmp_path / ".netrc").write_text("machine example.com\n")
        check = ExposedCredentialsCheck()
        result = check.run()

        assert not result.error
        fail_findings = [f for f in result.findings if f.status == Status.FAIL]
        assert len(fail_findings) >= 1
        assert fail_findings[0].severity == Severity.HIGH

    def test_aws_credentials_found_returns_fail(self, mocker, tmp_path):
        """Found AWS credentials produces a FAIL finding."""
        mocker.patch("pathlib.Path.home", return_value=tmp_path)
        aws_dir = tmp_path / ".aws"
        aws_dir.mkdir()
        (aws_dir / "credentials").write_text("[default]\naws_access_key_id=AKIA...\n")
        check = ExposedCredentialsCheck()
        result = check.run()

        assert not result.error
        fail_findings = [f for f in result.findings if f.status == Status.FAIL]
        assert len(fail_findings) >= 1

    def test_check_metadata(self):
        """ExposedCredentialsCheck class attributes are correctly set."""
        assert ExposedCredentialsCheck.check_id == "privacy.exposed_credentials"
        assert ExposedCredentialsCheck.section == "privacy"
