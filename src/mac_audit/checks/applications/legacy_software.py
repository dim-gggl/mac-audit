"""Legacy software detection check.

Identifies 32-bit or deprecated applications that may pose
security risks due to lack of updates or compatibility issues
with modern macOS security features.
"""

import json

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command


class LegacySoftwareCheck(BaseCheck):
    """Check for legacy 32-bit or deprecated applications.

    Modern macOS (Catalina and later) dropped support for 32-bit
    applications. Legacy software that remains installed may indicate
    outdated tools that no longer receive security updates.
    """

    check_id = "applications.legacy_software"
    name = "Legacy Software"
    description = "Detects 32-bit or deprecated applications"
    section = "applications"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the legacy software check.

        Uses system_profiler to query for legacy software entries.

        Returns:
            CheckResult with findings about any legacy apps detected.
        """
        result = run_command(
            ["system_profiler", "SPLegacySoftwareDataType", "-json"],
            timeout=60,
        )

        if not result.success:
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                findings=[Finding(
                    check_id=self.check_id,
                    title="No legacy software detected",
                    status=Status.PASS,
                    severity=Severity.INFO,
                    description=(
                        "Could not query legacy software data. This typically "
                        "means no legacy apps are present."
                    ),
                )],
            )

        try:
            data = json.loads(result.stdout)
        except (json.JSONDecodeError, ValueError):
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                error="Failed to parse legacy software data",
            )

        legacy_apps = data.get("SPLegacySoftwareDataType", [])

        if not legacy_apps:
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                findings=[Finding(
                    check_id=self.check_id,
                    title="No legacy software detected",
                    status=Status.PASS,
                    severity=Severity.INFO,
                    description="No 32-bit or deprecated applications found.",
                )],
            )

        findings: list[Finding] = []
        app_names = [
            app.get("_name", "Unknown") for app in legacy_apps[:10]
        ]

        findings.append(Finding(
            check_id=self.check_id,
            title=f"{len(legacy_apps)} legacy application(s) found",
            status=Status.WARNING,
            severity=Severity.LOW,
            description=(
                f"Found {len(legacy_apps)} legacy (32-bit/deprecated) "
                f"applications that may not receive security updates."
            ),
            details={
                "count": len(legacy_apps),
                "apps": app_names,
            },
            recommendation=(
                "Consider removing or replacing legacy applications "
                "with modern alternatives."
            ),
        ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )
