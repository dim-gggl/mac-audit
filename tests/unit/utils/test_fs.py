"""Tests for mac_audit.utils.fs file permission utilities.

Verifies that permission checking and file search functions
correctly evaluate filesystem attributes.
"""

from pathlib import Path

from mac_audit.utils.fs import (
    find_files_with_pattern,
    get_owner,
    get_permission_string,
    is_world_readable,
    is_world_writable,
)


class TestIsWorldReadable:
    """Tests for is_world_readable function."""

    def test_world_readable_file(self, tmp_path):
        """File with o+r permission returns True."""
        f = tmp_path / "readable.txt"
        f.write_text("data")
        f.chmod(0o644)
        assert is_world_readable(f) is True

    def test_restricted_file(self, tmp_path):
        """File with 600 permission returns False."""
        f = tmp_path / "private.txt"
        f.write_text("data")
        f.chmod(0o600)
        assert is_world_readable(f) is False

    def test_nonexistent_file(self, tmp_path):
        """Missing file returns False."""
        assert is_world_readable(tmp_path / "nope.txt") is False


class TestIsWorldWritable:
    """Tests for is_world_writable function."""

    def test_world_writable_file(self, tmp_path):
        """File with o+w permission returns True."""
        f = tmp_path / "writable.txt"
        f.write_text("data")
        f.chmod(0o666)
        assert is_world_writable(f) is True

    def test_restricted_file(self, tmp_path):
        """File with 600 permission returns False."""
        f = tmp_path / "private.txt"
        f.write_text("data")
        f.chmod(0o600)
        assert is_world_writable(f) is False

    def test_nonexistent_file(self, tmp_path):
        """Missing file returns False."""
        assert is_world_writable(tmp_path / "nope.txt") is False


class TestGetPermissionString:
    """Tests for get_permission_string function."""

    def test_known_permissions(self, tmp_path):
        """Returns correct octal string for known mode."""
        f = tmp_path / "test.txt"
        f.write_text("data")
        f.chmod(0o644)
        assert get_permission_string(f) == "0o644"

    def test_nonexistent_file(self, tmp_path):
        """Missing file returns empty string."""
        assert get_permission_string(tmp_path / "nope.txt") == ""


class TestGetOwner:
    """Tests for get_owner function."""

    def test_returns_owner_name(self, tmp_path):
        """Returns a non-empty owner string for existing file."""
        f = tmp_path / "test.txt"
        f.write_text("data")
        assert get_owner(f) != ""

    def test_nonexistent_file(self, tmp_path):
        """Missing file returns empty string."""
        assert get_owner(tmp_path / "nope.txt") == ""


class TestFindFilesWithPattern:
    """Tests for find_files_with_pattern function."""

    def test_finds_matching_files(self, tmp_path):
        """Finds files matching the given pattern."""
        (tmp_path / "secret.env").write_text("KEY=val")
        (tmp_path / "readme.md").write_text("# README")
        results = find_files_with_pattern(tmp_path, ["*.env"])
        assert len(results) == 1
        assert results[0].name == "secret.env"

    def test_respects_max_depth(self, tmp_path):
        """Ignores files deeper than max_depth."""
        deep = tmp_path / "a" / "b" / "c" / "d" / "e"
        deep.mkdir(parents=True)
        (deep / ".env").write_text("KEY=val")
        results = find_files_with_pattern(tmp_path, [".env"], max_depth=2)
        assert len(results) == 0

    def test_nonexistent_directory(self, tmp_path):
        """Non-existent directory returns empty list."""
        results = find_files_with_pattern(tmp_path / "nope", ["*.env"])
        assert results == []
