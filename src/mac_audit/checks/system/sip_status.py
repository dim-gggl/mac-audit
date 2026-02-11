"""System Integrity Protection (SIP) status check.

Verifies whether macOS System Integrity Protection is enabled,
which prevents unauthorized modification of system files and
processes even by root.
"""

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command


class SipStatusCheck(BaseCheck):
    """Check whether System Integrity Protection is enabled.

    SIP is a critical macOS security feature that restricts the root
    account and limits the actions that root can perform on protected
    parts of the operating system.
    """

    check_id = "system.sip_status"
    name = "System Integrity Protection"
    description = "Checks whether SIP is enabled to protect system files"
    section = "system"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the SIP status check.

        Returns:
            CheckResult with a PASS finding if SIP is enabled,
            FAIL with CRITICAL severity if disabled.
        """
        result = run_command(["csrutil", "status"])

        if not result.success:
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                error=f"Failed to query SIP status: {result.stderr}",
            )

        sip_enabled = "enabled" in result.stdout.lower()

        if sip_enabled:
            finding = Finding(
                check_id=self.check_id,
                title="System Integrity Protection is enabled",
                status=Status.PASS,
                severity=Severity.INFO,
                description="SIP is active and protecting system files.",
                details={"raw_output": result.stdout},
            )
        else:
            finding = Finding(
                check_id=self.check_id,
                title="System Integrity Protection is DISABLED",
                status=Status.FAIL,
                severity=Severity.CRITICAL,
                description=(
                    "SIP is disabled. System files and processes are "
                    "unprotected from modification."
                ),
                details={"raw_output": result.stdout},
                recommendation=(
                    "Re-enable SIP by booting into Recovery Mode and "
                    "running 'csrutil enable' in Terminal."
                ),
            )

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=[finding],
        )
