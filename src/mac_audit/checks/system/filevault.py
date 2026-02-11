"""FileVault disk encryption status check.

Verifies whether FileVault full-disk encryption is enabled,
which protects data at rest if the device is stolen or
physically compromised.
"""

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command


class FileVaultCheck(BaseCheck):
    """Check whether FileVault disk encryption is enabled.

    FileVault encrypts the entire startup volume, ensuring that
    data cannot be accessed without the correct login credentials
    or recovery key.
    """

    check_id = "system.filevault"
    name = "FileVault Encryption"
    description = "Checks whether full-disk encryption is active"
    section = "system"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the FileVault status check.

        Returns:
            CheckResult with PASS if FileVault is on, FAIL with
            CRITICAL severity if off.
        """
        result = run_command(["fdesetup", "status"])

        if not result.success:
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                error=f"Failed to query FileVault status: {result.stderr}",
            )

        filevault_on = "on" in result.stdout.lower()

        if filevault_on:
            finding = Finding(
                check_id=self.check_id,
                title="FileVault encryption is enabled",
                status=Status.PASS,
                severity=Severity.INFO,
                description="Full-disk encryption is active.",
                details={"raw_output": result.stdout},
            )
        else:
            finding = Finding(
                check_id=self.check_id,
                title="FileVault encryption is DISABLED",
                status=Status.FAIL,
                severity=Severity.CRITICAL,
                description=(
                    "Disk encryption is not active. Data on this volume "
                    "is accessible without authentication if the device "
                    "is physically compromised."
                ),
                details={"raw_output": result.stdout},
                recommendation="Enable FileVault to encrypt the startup volume.",
                remediation_command="sudo fdesetup enable",
                requires_sudo=True,
            )

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=[finding],
        )
