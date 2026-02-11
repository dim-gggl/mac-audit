"""Tests for mac_audit.checks.persistence.kernel_extensions check.

Verifies that KernelExtensionsCheck correctly identifies third-party
system and kernel extensions.
"""

from mac_audit.checks.persistence.kernel_extensions import KernelExtensionsCheck
from mac_audit.core.models import Status
from mac_audit.utils.command import CommandResult


class TestKernelExtensionsCheck:
    """Tests for KernelExtensionsCheck with mocked command output."""

    def test_no_third_party_returns_pass(self, mocker):
        """No third-party extensions produces a PASS finding."""
        mocker.patch(
            "mac_audit.checks.persistence.kernel_extensions.run_command",
            side_effect=[
                CommandResult(success=True, stdout="--- com.apple.driver.foo\n", stderr="", return_code=0),
                CommandResult(success=True, stdout="Index Refs Address  Size  Wired  Name (Version)\n   1  10  0x1234   0x100 0x50   com.apple.kpi.bsd (1.0)\n", stderr="", return_code=0),
            ],
        )
        check = KernelExtensionsCheck()
        result = check.run()

        assert not result.error
        pass_findings = [f for f in result.findings if f.status == Status.PASS]
        assert len(pass_findings) >= 1

    def test_third_party_kext_returns_warning(self, mocker):
        """Third-party kext produces a WARNING finding."""
        mocker.patch(
            "mac_audit.checks.persistence.kernel_extensions.run_command",
            side_effect=[
                CommandResult(success=True, stdout="", stderr="", return_code=0),
                CommandResult(
                    success=True,
                    stdout=(
                        "Index Refs Address  Size  Wired  Name (Version)\n"
                        "   5   1  0xabcd   0x200 0x100  com.vmware.kext.vmx86 (16.0.0)\n"
                    ),
                    stderr="", return_code=0,
                ),
            ],
        )
        check = KernelExtensionsCheck()
        result = check.run()

        assert not result.error
        warn_findings = [f for f in result.findings if f.status == Status.WARNING]
        assert len(warn_findings) >= 1

    def test_check_metadata(self):
        """KernelExtensionsCheck class attributes are correctly set."""
        assert KernelExtensionsCheck.check_id == "persistence.kernel_extensions"
        assert KernelExtensionsCheck.section == "persistence"
