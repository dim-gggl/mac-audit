"""Automatic software updates status check.

Verifies whether macOS automatic update mechanisms are enabled,
ensuring the system receives security patches promptly.
"""

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command


class AutoUpdatesCheck(BaseCheck):
    """Check whether automatic software updates are enabled.

    Automatic updates ensure that critical security patches are
    applied without delay, reducing the window of vulnerability
    for known exploits.
    """

    check_id = "system.auto_updates"
    name = "Automatic Updates"
    description = "Checks whether automatic software updates are enabled"
    section = "system"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the automatic updates check.

        Reads the SoftwareUpdate preferences to determine if automatic
        checking and installation are enabled.

        Returns:
            CheckResult with findings based on update configuration state.
        """
        findings: list[Finding] = []

        # Check if automatic check is enabled
        check_result = run_command([
            "defaults", "read",
            "/Library/Preferences/com.apple.SoftwareUpdate",
            "AutomaticCheckEnabled",
        ])

        auto_check = check_result.success and check_result.stdout.strip() == "1"

        # Check if automatic download is enabled
        download_result = run_command([
            "defaults", "read",
            "/Library/Preferences/com.apple.SoftwareUpdate",
            "AutomaticDownload",
        ])

        auto_download = download_result.success and download_result.stdout.strip() == "1"

        # Check if critical updates are auto-installed
        critical_result = run_command([
            "defaults", "read",
            "/Library/Preferences/com.apple.SoftwareUpdate",
            "CriticalUpdateInstall",
        ])

        auto_critical = critical_result.success and critical_result.stdout.strip() == "1"

        if auto_check and auto_download and auto_critical:
            findings.append(Finding(
                check_id=self.check_id,
                title="Automatic updates fully enabled",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    "Automatic checking, downloading, and critical update "
                    "installation are all enabled."
                ),
                details={
                    "auto_check": auto_check,
                    "auto_download": auto_download,
                    "auto_critical": auto_critical,
                },
            ))
        else:
            if not auto_check:
                findings.append(Finding(
                    check_id=self.check_id,
                    title="Automatic update checking is disabled",
                    status=Status.FAIL,
                    severity=Severity.HIGH,
                    description="The system does not automatically check for updates.",
                    details={"auto_check": False},
                    recommendation="Enable automatic update checking.",
                    remediation_command=(
                        "sudo defaults write "
                        "/Library/Preferences/com.apple.SoftwareUpdate "
                        "AutomaticCheckEnabled -bool true"
                    ),
                    requires_sudo=True,
                ))

            if not auto_download:
                findings.append(Finding(
                    check_id=self.check_id,
                    title="Automatic update download is disabled",
                    status=Status.WARNING,
                    severity=Severity.MEDIUM,
                    description="Updates are not automatically downloaded.",
                    details={"auto_download": False},
                    recommendation="Enable automatic update downloads.",
                    remediation_command=(
                        "sudo defaults write "
                        "/Library/Preferences/com.apple.SoftwareUpdate "
                        "AutomaticDownload -bool true"
                    ),
                    requires_sudo=True,
                ))

            if not auto_critical:
                findings.append(Finding(
                    check_id=self.check_id,
                    title="Critical update auto-install is disabled",
                    status=Status.FAIL,
                    severity=Severity.HIGH,
                    description="Critical security updates are not auto-installed.",
                    details={"auto_critical": False},
                    recommendation="Enable automatic critical update installation.",
                    remediation_command=(
                        "sudo defaults write "
                        "/Library/Preferences/com.apple.SoftwareUpdate "
                        "CriticalUpdateInstall -bool true"
                    ),
                    requires_sudo=True,
                ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )
