"""Remote access services status check.

Verifies whether remote access services (SSH, Remote Desktop,
Screen Sharing) are enabled, which increase the attack surface
if not properly secured.
"""

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command


class RemoteAccessCheck(BaseCheck):
    """Check status of remote access services.

    Remote access services like SSH, Apple Remote Desktop, and
    Screen Sharing provide network-accessible entry points that
    should be disabled when not actively needed.
    """

    check_id = "system.remote_access"
    name = "Remote Access Services"
    description = "Checks for enabled remote access services (SSH, ARD, Screen Sharing)"
    section = "system"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the remote access services check.

        Returns:
            CheckResult with findings for each remote access service,
            flagging any that are enabled as warnings or failures.
        """
        findings: list[Finding] = []

        self._check_ssh(findings)
        self._check_screen_sharing(findings)
        self._check_remote_management(findings)

        # If no services are enabled, add a PASS finding
        active_services = [
            f for f in findings if f.status in (Status.FAIL, Status.WARNING)
        ]
        if not active_services:
            findings.append(Finding(
                check_id=self.check_id,
                title="No remote access services enabled",
                status=Status.PASS,
                severity=Severity.INFO,
                description="All remote access services are disabled.",
            ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _check_ssh(self, findings: list[Finding]) -> None:
        """Check whether Remote Login (SSH) is enabled.

        Args:
            findings: List to append SSH-related findings to.
        """
        result = run_command(["systemsetup", "-getremotelogin"])

        if not result.success:
            return

        if "on" in result.stdout.lower():
            findings.append(Finding(
                check_id=self.check_id,
                title="Remote Login (SSH) is enabled",
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description=(
                    "SSH access is enabled. While useful for remote "
                    "administration, it expands the attack surface."
                ),
                details={"service": "ssh", "raw_output": result.stdout},
                recommendation=(
                    "Disable SSH if not actively needed, or restrict "
                    "access to specific users."
                ),
                remediation_command="sudo systemsetup -setremotelogin off",
                requires_sudo=True,
            ))

    def _check_screen_sharing(self, findings: list[Finding]) -> None:
        """Check whether Screen Sharing is enabled.

        Args:
            findings: List to append Screen Sharing findings to.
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
                    "Screen Sharing is active, allowing remote viewing "
                    "and control of this machine."
                ),
                details={"service": "screen_sharing"},
                recommendation="Disable Screen Sharing if not actively needed.",
            ))

    def _check_remote_management(self, findings: list[Finding]) -> None:
        """Check whether Apple Remote Desktop management is enabled.

        Args:
            findings: List to append ARD-related findings to.
        """
        result = run_command([
            "defaults", "read",
            "/Library/Preferences/com.apple.RemoteManagement",
            "ARD_AllLocalUsers",
        ])

        if result.success and result.stdout.strip() == "1":
            findings.append(Finding(
                check_id=self.check_id,
                title="Apple Remote Desktop is enabled for all users",
                status=Status.FAIL,
                severity=Severity.HIGH,
                description=(
                    "Remote Desktop management is enabled for all local "
                    "users, granting broad remote administration access."
                ),
                details={"service": "ard"},
                recommendation=(
                    "Restrict ARD access to specific admin users or "
                    "disable it entirely."
                ),
            ))
