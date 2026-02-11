"""Tests for mac_audit.checks.applications.app_permissions check.

Verifies that AppPermissionsCheck correctly reads the TCC database
and reports on granted sensitive permissions.
"""

from unittest.mock import MagicMock, patch

from mac_audit.checks.applications.app_permissions import AppPermissionsCheck
from mac_audit.core.models import Status


class TestAppPermissionsCheck:
    """Tests for AppPermissionsCheck with mocked TCC database."""

    def test_no_tcc_database_returns_error(self, mocker):
        """Missing TCC database produces an error."""
        mocker.patch("os.path.exists", return_value=False)
        check = AppPermissionsCheck()
        result = check.run()

        assert result.error
        assert "not found" in result.error.lower()

    def test_permissions_found_returns_findings(self, mocker):
        """Granted TCC permissions produce findings."""
        mocker.patch("os.path.exists", return_value=True)
        mock_conn = MagicMock()
        mock_cursor = MagicMock()
        mock_cursor.fetchall.return_value = [
            ("kTCCServiceCamera", "com.zoom.us", 2),
            ("kTCCServiceMicrophone", "com.zoom.us", 2),
        ]
        mock_conn.cursor.return_value = mock_cursor
        mocker.patch("sqlite3.connect", return_value=mock_conn)

        check = AppPermissionsCheck()
        result = check.run()

        assert not result.error
        assert len(result.findings) >= 2

    def test_check_metadata(self):
        """AppPermissionsCheck class attributes are correctly set."""
        assert AppPermissionsCheck.check_id == "applications.app_permissions"
        assert AppPermissionsCheck.section == "applications"
