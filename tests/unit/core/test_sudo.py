"""Tests for mac_audit.core.sudo SudoManager.

Verifies that the SudoManager correctly handles sudo authorization
flows including pre-authorization, decline, and credential caching.
"""

from unittest.mock import MagicMock, patch

from mac_audit.core.sudo import SudoManager


class TestSudoManager:
    """Tests for SudoManager sudo elevation logic."""

    def test_pre_authorized_returns_true(self):
        """Pre-authorized manager returns True immediately."""
        manager = SudoManager(pre_authorized=True)
        assert manager.ensure_sudo("reason") is True

    def test_pre_declined_returns_false(self):
        """Pre-declined manager returns False immediately."""
        manager = SudoManager(pre_declined=True)
        assert manager.ensure_sudo("reason") is False

    def test_cached_credentials_returns_true(self, mocker):
        """Valid cached sudo credentials returns True."""
        manager = SudoManager()
        mocker.patch.object(manager, "_validate_sudo", return_value=True)

        assert manager.ensure_sudo("reason") is True
        assert manager.authorized is True

    def test_user_grants_sudo(self, mocker):
        """User confirming sudo prompt caches authorization."""
        manager = SudoManager()
        mocker.patch.object(manager, "_validate_sudo", return_value=False)
        mocker.patch("mac_audit.core.sudo.Confirm.ask", return_value=True)
        mocker.patch.object(manager, "_request_sudo", return_value=True)

        assert manager.ensure_sudo("reason") is True
        assert manager.authorized is True

    def test_user_declines_sudo(self, mocker):
        """User declining sudo marks declined for session."""
        manager = SudoManager()
        mocker.patch.object(manager, "_validate_sudo", return_value=False)
        mocker.patch("mac_audit.core.sudo.Confirm.ask", return_value=False)

        assert manager.ensure_sudo("reason") is False
        assert manager.declined is True

    def test_declined_prevents_re_prompting(self, mocker):
        """Once declined, subsequent calls return False without prompt."""
        manager = SudoManager()
        manager.declined = True

        assert manager.ensure_sudo("reason") is False

    def test_validate_sudo_returns_false_on_timeout(self, mocker):
        """Timeout during sudo validation returns False."""
        import subprocess

        mocker.patch(
            "subprocess.run",
            side_effect=subprocess.TimeoutExpired(cmd="sudo", timeout=5),
        )
        manager = SudoManager()
        assert manager._validate_sudo() is False
