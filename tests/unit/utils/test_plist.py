"""Tests for mac_audit.utils.plist plist reading utilities.

Verifies that read_plist and read_defaults correctly parse plist
files and defaults values.
"""

import plistlib

from mac_audit.utils.command import CommandResult
from mac_audit.utils.plist import read_defaults, read_plist


class TestReadPlist:
    """Tests for read_plist function."""

    def test_reads_valid_plist(self, tmp_path):
        """Correctly reads a valid XML plist file."""
        data = {"Label": "com.example.test", "Enabled": True}
        plist_path = tmp_path / "test.plist"
        with plist_path.open("wb") as f:
            plistlib.dump(data, f)

        result = read_plist(plist_path)
        assert result["Label"] == "com.example.test"
        assert result["Enabled"] is True

    def test_nonexistent_file_returns_empty(self, tmp_path):
        """Missing file returns empty dict."""
        result = read_plist(tmp_path / "nope.plist")
        assert result == {}

    def test_invalid_plist_returns_empty(self, tmp_path):
        """Malformed plist returns empty dict."""
        bad_plist = tmp_path / "bad.plist"
        bad_plist.write_text("this is not a plist")
        result = read_plist(bad_plist)
        assert result == {}


class TestReadDefaults:
    """Tests for read_defaults function."""

    def test_reads_defaults_value(self, mocker):
        """Successful defaults read returns stdout."""
        mocker.patch(
            "mac_audit.utils.plist.run_command",
            return_value=CommandResult(
                success=True, stdout="1\n", stderr="", return_code=0,
            ),
        )
        result = read_defaults("com.apple.alf", "globalstate")
        assert result == "1\n"

    def test_failed_defaults_returns_empty(self, mocker):
        """Failed defaults read returns empty string."""
        mocker.patch(
            "mac_audit.utils.plist.run_command",
            return_value=CommandResult(
                success=False, stdout="", stderr="not found", return_code=1,
            ),
        )
        result = read_defaults("com.apple.nonexistent")
        assert result == ""
