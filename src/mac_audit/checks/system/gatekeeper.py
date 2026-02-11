"""Gatekeeper status check.

Verifies whether macOS Gatekeeper is enabled, which controls
which applications are allowed to run based on their source
and code signing status.
"""

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command


class GatekeeperCheck(BaseCheck):
    """Check whether Gatekeeper app execution policy is enabled.

    Gatekeeper enforces code signing and verifies downloaded
    applications before allowing them to run, protecting against
    malware distributed outside the App Store.
    """

    check_id = "system.gatekeeper"
    name = "Gatekeeper"
    description = "Checks whether Gatekeeper restricts app installation sources"
    section = "system"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the Gatekeeper status check.

        Returns:
            CheckResult with PASS if Gatekeeper is enabled (assessments
            enabled), FAIL with HIGH severity if disabled.
        """
        result = run_command(["spctl", "--status"])

        if not result.success and "disabled" not in result.stderr.lower():
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                error=f"Failed to query Gatekeeper status: {result.stderr}",
            )

        # spctl --status outputs to stderr on some macOS versions
        output = (result.stdout + " " + result.stderr).lower()
        gatekeeper_enabled = "assessments enabled" in output

        if gatekeeper_enabled:
            finding = Finding(
                check_id=self.check_id,
                title="Gatekeeper is enabled",
                status=Status.PASS,
                severity=Severity.INFO,
                description="Gatekeeper is enforcing app source restrictions.",
                details={"raw_output": result.stdout or result.stderr},
            )
        else:
            finding = Finding(
                check_id=self.check_id,
                title="Gatekeeper is DISABLED",
                status=Status.FAIL,
                severity=Severity.HIGH,
                description=(
                    "Gatekeeper is disabled. Applications from unidentified "
                    "developers can run without warning."
                ),
                details={"raw_output": result.stdout or result.stderr},
                recommendation="Re-enable Gatekeeper to restrict app sources.",
                remediation_command="sudo spctl --master-enable",
                requires_sudo=True,
            )

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=[finding],
        )
