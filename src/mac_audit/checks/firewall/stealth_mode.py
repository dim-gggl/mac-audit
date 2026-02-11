"""Firewall stealth mode status check.

Verifies whether macOS firewall stealth mode is enabled, which
prevents the system from responding to ICMP probes and
unsolicited connection attempts, making the machine less
discoverable on the network.
"""

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command


class StealthModeCheck(BaseCheck):
    """Check whether firewall stealth mode is enabled.

    When stealth mode is active, the system does not respond to
    ping requests or connection attempts from closed TCP/UDP ports,
    reducing network visibility and the effectiveness of port scans.
    """

    check_id = "firewall.stealth_mode"
    name = "Firewall Stealth Mode"
    description = "Checks whether firewall stealth mode is enabled"
    section = "firewall"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the stealth mode check.

        Returns:
            CheckResult with PASS if stealth mode is enabled (1),
            WARNING if disabled (0).
        """
        result = run_command([
            "defaults", "read",
            "/Library/Preferences/com.apple.alf",
            "stealthenabled",
        ])

        if not result.success:
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                error=f"Failed to query stealth mode: {result.stderr}",
            )

        enabled = result.stdout.strip() == "1"

        if enabled:
            finding = Finding(
                check_id=self.check_id,
                title="Firewall stealth mode is enabled",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    "Stealth mode is active. The system does not respond "
                    "to unsolicited network probes."
                ),
                details={"stealthenabled": "1"},
            )
        else:
            finding = Finding(
                check_id=self.check_id,
                title="Firewall stealth mode is disabled",
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description=(
                    "Stealth mode is off. The system responds to ICMP "
                    "ping requests and unsolicited connection attempts, "
                    "making it more visible on the network."
                ),
                details={"stealthenabled": result.stdout.strip()},
                recommendation=(
                    "Enable stealth mode to reduce network visibility "
                    "and resist port scanning."
                ),
                remediation_command=(
                    "sudo defaults write "
                    "/Library/Preferences/com.apple.alf "
                    "stealthenabled -int 1"
                ),
                requires_sudo=True,
            )

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=[finding],
        )
