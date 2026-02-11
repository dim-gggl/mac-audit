"""Installed applications security check.

Inventories all installed applications using system_profiler and
checks for unsigned apps or apps from unknown sources that may
pose a security risk.
"""

import json

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command


class InstalledAppsCheck(BaseCheck):
    """Check installed applications for unsigned or untrusted software.

    Scans the full application inventory via system_profiler to
    identify apps that lack valid code signatures or originate
    from unknown sources outside the App Store.
    """

    check_id = "applications.installed_apps"
    name = "Installed Applications"
    description = "Checks for unsigned or untrusted installed applications"
    section = "applications"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the installed applications security check.

        Returns:
            CheckResult with findings about unsigned or untrusted
            applications, including total and unsigned counts.
        """
        result = run_command(
            ["system_profiler", "SPApplicationsDataType", "-json"],
            timeout=60,
        )

        if not result.success:
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                error=(
                    f"Failed to query installed applications: {result.stderr}"
                ),
            )

        try:
            data = json.loads(result.stdout)
        except json.JSONDecodeError as exc:
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                error=f"Failed to parse application data: {exc}",
            )

        apps = data.get("SPApplicationsDataType", [])
        findings: list[Finding] = []
        unsigned_apps = []
        unknown_source_apps = []

        for app in apps:
            app_name = app.get("_name", "Unknown")
            obtained_from = app.get("obtained_from", "").lower()
            signed = app.get("signed_by", [])
            path = app.get("path", "")

            if not signed:
                unsigned_apps.append({
                    "name": app_name,
                    "path": path,
                    "obtained_from": obtained_from,
                })

            if obtained_from and obtained_from not in (
                "apple",
                "mac_app_store",
                "identified_developer",
            ):
                unknown_source_apps.append({
                    "name": app_name,
                    "path": path,
                    "obtained_from": obtained_from,
                })

        total_count = len(apps)
        unsigned_count = len(unsigned_apps)
        unknown_count = len(unknown_source_apps)

        if unsigned_apps:
            # Limit detail list to avoid enormous output
            display_list = unsigned_apps[:20]
            findings.append(Finding(
                check_id=self.check_id,
                title=f"{unsigned_count} unsigned application(s) found",
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description=(
                    f"{unsigned_count} of {total_count} installed "
                    f"applications lack a valid code signature."
                ),
                details={
                    "unsigned_count": unsigned_count,
                    "unsigned_apps": display_list,
                    "truncated": unsigned_count > 20,
                },
                recommendation=(
                    "Review unsigned applications and remove any that "
                    "are not recognized or trusted."
                ),
            ))

        if unknown_source_apps:
            display_list = unknown_source_apps[:20]
            findings.append(Finding(
                check_id=self.check_id,
                title=f"{unknown_count} app(s) from unknown sources",
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description=(
                    f"{unknown_count} application(s) were obtained from "
                    f"unknown or unverified sources."
                ),
                details={
                    "unknown_source_count": unknown_count,
                    "unknown_source_apps": display_list,
                    "truncated": unknown_count > 20,
                },
                recommendation=(
                    "Verify the legitimacy of applications from unknown "
                    "sources. Prefer apps from the App Store or identified "
                    "developers."
                ),
            ))

        if not findings:
            findings.append(Finding(
                check_id=self.check_id,
                title="All installed applications are signed",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    f"All {total_count} installed applications have valid "
                    f"code signatures and known sources."
                ),
                details={"total_apps": total_count},
            ))

        # Always include a summary finding with counts
        findings.append(Finding(
            check_id=self.check_id,
            title="Application inventory summary",
            status=Status.PASS if not unsigned_apps else Status.WARNING,
            severity=Severity.INFO,
            description=(
                f"Total: {total_count}, Unsigned: {unsigned_count}, "
                f"Unknown source: {unknown_count}"
            ),
            details={
                "total_apps": total_count,
                "unsigned_count": unsigned_count,
                "unknown_source_count": unknown_count,
            },
        ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )
