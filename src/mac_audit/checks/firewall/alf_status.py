"""Application Layer Firewall (ALF) status check.

Verifies whether the macOS Application Layer Firewall is enabled,
which controls inbound connections on a per-application basis and
is the primary user-facing firewall on macOS.
"""

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command

_ALF_MODES = {
    "0": "Off",
    "1": "On (specific services)",
    "2": "On (essential services only)",
}


class AlfStatusCheck(BaseCheck):
    """Check whether the Application Layer Firewall is enabled.

    The ALF controls which applications and services are allowed to
    accept incoming network connections. A globalstate of 0 means
    the firewall is off, 1 allows specific services, and 2 blocks
    all incoming connections except essential system services.
    """

    check_id = "firewall.alf_status"
    name = "Application Layer Firewall"
    description = "Checks whether the macOS ALF firewall is enabled"
    section = "firewall"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the ALF status check.

        Returns:
            CheckResult with PASS if globalstate is 1 or 2,
            FAIL with HIGH severity if globalstate is 0 (off).
        """
        result = run_command([
            "defaults", "read",
            "/Library/Preferences/com.apple.alf",
            "globalstate",
        ])

        if not result.success:
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                error=f"Failed to query ALF status: {result.stderr}",
            )

        state = result.stdout.strip()
        mode_label = _ALF_MODES.get(state, f"Unknown ({state})")

        if state in ("1", "2"):
            finding = Finding(
                check_id=self.check_id,
                title="Application Layer Firewall is enabled",
                status=Status.PASS,
                severity=Severity.INFO,
                description=f"ALF is active in mode: {mode_label}.",
                details={"globalstate": state, "mode": mode_label},
            )
        else:
            finding = Finding(
                check_id=self.check_id,
                title="Application Layer Firewall is DISABLED",
                status=Status.FAIL,
                severity=Severity.HIGH,
                description=(
                    "The macOS Application Layer Firewall is turned off. "
                    "All incoming connections are allowed without filtering."
                ),
                details={"globalstate": state, "mode": mode_label},
                recommendation=(
                    "Enable the firewall via System Settings > Network > "
                    "Firewall, or use the command below."
                ),
                remediation_command=(
                    "sudo defaults write "
                    "/Library/Preferences/com.apple.alf globalstate -int 1"
                ),
                requires_sudo=True,
            )

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=[finding],
        )
