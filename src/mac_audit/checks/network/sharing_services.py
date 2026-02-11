"""Sharing services security check.

Examines macOS sharing services (File Sharing, Screen Sharing,
Remote Login, Remote Management, and others) to identify any
that are enabled, as each active service expands the system's
network attack surface.
"""

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command


class SharingServicesCheck(BaseCheck):
    """Check for enabled macOS sharing services.

    Each sharing service that is enabled creates a potential network
    entry point. This check identifies all active sharing services
    and recommends disabling those that are not actively needed.
    """

    check_id = "network.sharing_services"
    name = "Sharing Services"
    description = "Checks for enabled sharing services that increase the attack surface"
    section = "network"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the sharing services check.

        Returns:
            CheckResult with WARNING or FAIL for each enabled sharing
            service, PASS if all are disabled.
        """
        findings: list[Finding] = []

        self._check_file_sharing(findings)
        self._check_screen_sharing(findings)
        self._check_remote_login(findings)
        self._check_remote_management(findings)
        self._check_remote_apple_events(findings)
        self._check_internet_sharing(findings)

        active_services = [
            f for f in findings if f.status in (Status.FAIL, Status.WARNING)
        ]

        if not active_services:
            findings.append(Finding(
                check_id=self.check_id,
                title="No sharing services enabled",
                status=Status.PASS,
                severity=Severity.INFO,
                description="All checked sharing services are disabled.",
            ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _is_service_loaded(self, label: str) -> bool:
        """Check whether a launchd service is loaded and running.

        Args:
            label: The launchd service label to check.

        Returns:
            True if the service is currently loaded, False otherwise.
        """
        result = run_command(["launchctl", "list"])
        if not result.success:
            return False
        return label in result.stdout

    def _check_file_sharing(self, findings: list[Finding]) -> None:
        """Check whether File Sharing (SMB) is enabled.

        Args:
            findings: List to append findings to.
        """
        result = run_command([
            "defaults", "read",
            "/Library/Preferences/SystemConfiguration/com.apple.smb.server",
            "EnabledServices",
        ])

        smb_loaded = self._is_service_loaded("com.apple.smbd")

        if smb_loaded or (result.success and "disk" in result.stdout.lower()):
            findings.append(Finding(
                check_id=self.check_id,
                title="File Sharing (SMB) is enabled",
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description=(
                    "SMB File Sharing is active, allowing other devices to "
                    "access shared folders on this machine over the network."
                ),
                details={"service": "smb"},
                recommendation=(
                    "Disable File Sharing in System Settings > General > "
                    "Sharing if not actively needed."
                ),
            ))

    def _check_screen_sharing(self, findings: list[Finding]) -> None:
        """Check whether Screen Sharing is enabled.

        Args:
            findings: List to append findings to.
        """
        result = run_command([
            "defaults", "read",
            "/Library/Preferences/com.apple.RemoteManagement",
            "VNCEnabled",
        ])

        if result.success and result.stdout.strip() == "1":
            findings.append(Finding(
                check_id=self.check_id,
                title="Screen Sharing (VNC) is enabled",
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description=(
                    "Screen Sharing is active, allowing remote viewing and "
                    "control of this machine."
                ),
                details={"service": "screen_sharing"},
                recommendation=(
                    "Disable Screen Sharing in System Settings > General > "
                    "Sharing if not actively needed."
                ),
            ))

    def _check_remote_login(self, findings: list[Finding]) -> None:
        """Check whether Remote Login (SSH) is enabled.

        Args:
            findings: List to append findings to.
        """
        result = run_command(["systemsetup", "-getremotelogin"])

        if result.success and "on" in result.stdout.lower():
            findings.append(Finding(
                check_id=self.check_id,
                title="Remote Login (SSH) is enabled",
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description=(
                    "SSH access is enabled, allowing remote terminal "
                    "connections to this machine."
                ),
                details={"service": "ssh"},
                recommendation=(
                    "Disable Remote Login in System Settings > General > "
                    "Sharing if not actively needed."
                ),
                remediation_command="sudo systemsetup -setremotelogin off",
                requires_sudo=True,
            ))

    def _check_remote_management(self, findings: list[Finding]) -> None:
        """Check whether Remote Management (ARD) is enabled.

        Args:
            findings: List to append findings to.
        """
        result = run_command([
            "defaults", "read",
            "/Library/Preferences/com.apple.RemoteManagement",
            "ARD_AllLocalUsers",
        ])

        if result.success and result.stdout.strip() == "1":
            findings.append(Finding(
                check_id=self.check_id,
                title="Remote Management (ARD) is enabled",
                status=Status.FAIL,
                severity=Severity.HIGH,
                description=(
                    "Apple Remote Desktop management is enabled for all "
                    "local users, providing broad remote administration "
                    "access to this machine."
                ),
                details={"service": "ard"},
                recommendation=(
                    "Disable Remote Management in System Settings > "
                    "General > Sharing, or restrict to specific users."
                ),
            ))

    def _check_remote_apple_events(self, findings: list[Finding]) -> None:
        """Check whether Remote Apple Events are enabled.

        Args:
            findings: List to append findings to.
        """
        result = run_command(["systemsetup", "-getremoteappleevents"])

        if result.success and "on" in result.stdout.lower():
            findings.append(Finding(
                check_id=self.check_id,
                title="Remote Apple Events are enabled",
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description=(
                    "Remote Apple Events allow other machines to send "
                    "AppleScript commands to this Mac."
                ),
                details={"service": "remote_apple_events"},
                recommendation=(
                    "Disable Remote Apple Events in System Settings > "
                    "General > Sharing."
                ),
                remediation_command=(
                    "sudo systemsetup -setremoteappleevents off"
                ),
                requires_sudo=True,
            ))

    def _check_internet_sharing(self, findings: list[Finding]) -> None:
        """Check whether Internet Sharing is enabled.

        Args:
            findings: List to append findings to.
        """
        result = run_command([
            "defaults", "read",
            "/Library/Preferences/SystemConfiguration/com.apple.nat",
            "NAT",
        ])

        if result.success and "Enabled = 1" in result.stdout:
            findings.append(Finding(
                check_id=self.check_id,
                title="Internet Sharing is enabled",
                status=Status.FAIL,
                severity=Severity.HIGH,
                description=(
                    "Internet Sharing is active, turning this Mac into a "
                    "network router. This can expose the internal network "
                    "to unauthorized access."
                ),
                details={"service": "internet_sharing"},
                recommendation=(
                    "Disable Internet Sharing in System Settings > "
                    "General > Sharing."
                ),
            ))
