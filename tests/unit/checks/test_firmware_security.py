"""Tests for mac_audit.checks.system.firmware_security check.

Verifies that FirmwareSecurityCheck correctly evaluates secure boot
status on both Apple Silicon and Intel platforms.
"""

from mac_audit.checks.system.firmware_security import FirmwareSecurityCheck
from mac_audit.core.models import Severity, Status
from mac_audit.utils.command import CommandResult


class TestFirmwareSecurityCheck:
    """Tests for FirmwareSecurityCheck with mocked command output."""

    def test_apple_silicon_full_security_returns_pass(self, mocker):
        """Apple Silicon in Full Security mode produces a PASS finding."""
        mocker.patch(
            "mac_audit.checks.system.firmware_security.is_apple_silicon",
            return_value=True,
        )
        mocker.patch(
            "mac_audit.checks.system.firmware_security.run_command",
            side_effect=[
                CommandResult(success=True, stdout="{}", stderr="", return_code=0),
                CommandResult(
                    success=True,
                    stdout="Full Security mode enabled\n",
                    stderr="", return_code=0,
                ),
            ],
        )
        check = FirmwareSecurityCheck()
        result = check.run()

        assert not result.error
        assert len(result.findings) >= 1
        assert result.findings[0].status == Status.PASS
        assert "full security" in result.findings[0].title.lower()

    def test_apple_silicon_reduced_security_returns_warning(self, mocker):
        """Apple Silicon in Reduced Security mode produces a WARNING."""
        mocker.patch(
            "mac_audit.checks.system.firmware_security.is_apple_silicon",
            return_value=True,
        )
        mocker.patch(
            "mac_audit.checks.system.firmware_security.run_command",
            side_effect=[
                CommandResult(success=True, stdout="{}", stderr="", return_code=0),
                CommandResult(
                    success=True,
                    stdout="Reduced Security mode\n",
                    stderr="", return_code=0,
                ),
            ],
        )
        check = FirmwareSecurityCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.WARNING

    def test_intel_t2_detected_returns_pass(self, mocker):
        """Intel Mac with T2 chip produces a PASS finding."""
        mocker.patch(
            "mac_audit.checks.system.firmware_security.is_apple_silicon",
            return_value=False,
        )
        mocker.patch(
            "mac_audit.checks.system.firmware_security.run_command",
            return_value=CommandResult(
                success=True,
                stdout="Apple T2 Security Chip:\n  Model: T2\n",
                stderr="", return_code=0,
            ),
        )
        check = FirmwareSecurityCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.PASS
        assert "t2" in result.findings[0].title.lower()

    def test_intel_no_t2_returns_warning(self, mocker):
        """Intel Mac without T2 chip produces a WARNING finding."""
        mocker.patch(
            "mac_audit.checks.system.firmware_security.is_apple_silicon",
            return_value=False,
        )
        mocker.patch(
            "mac_audit.checks.system.firmware_security.run_command",
            return_value=CommandResult(
                success=True, stdout="No hardware info\n", stderr="",
                return_code=0,
            ),
        )
        check = FirmwareSecurityCheck()
        result = check.run()

        assert not result.error
        assert result.findings[0].status == Status.WARNING

    def test_check_metadata(self):
        """FirmwareSecurityCheck class attributes are correctly set."""
        assert FirmwareSecurityCheck.check_id == "system.firmware_security"
        assert FirmwareSecurityCheck.section == "system"
        assert FirmwareSecurityCheck.requires_sudo is False
