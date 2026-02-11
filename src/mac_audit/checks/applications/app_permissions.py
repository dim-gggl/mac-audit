"""Application permissions (TCC) security check.

Inspects the macOS Transparency, Consent, and Control database to
report which applications have been granted sensitive permissions
such as camera, microphone, accessibility, and full disk access.
"""

import os
import sqlite3

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck

# TCC service identifiers mapped to human-readable names
_TCC_SERVICES = {
    "kTCCServiceCamera": "Camera",
    "kTCCServiceMicrophone": "Microphone",
    "kTCCServiceAccessibility": "Accessibility",
    "kTCCServiceSystemPolicyAllFiles": "Full Disk Access",
    "kTCCServiceScreenCapture": "Screen Recording",
    "kTCCServiceListenEvent": "Input Monitoring",
    "kTCCServiceSystemPolicyDesktopFolder": "Desktop Folder",
    "kTCCServiceSystemPolicyDocumentsFolder": "Documents Folder",
    "kTCCServiceSystemPolicyDownloadsFolder": "Downloads Folder",
}

# Permissions considered high-sensitivity
_HIGH_SENSITIVITY_SERVICES = frozenset({
    "kTCCServiceCamera",
    "kTCCServiceMicrophone",
    "kTCCServiceAccessibility",
    "kTCCServiceSystemPolicyAllFiles",
    "kTCCServiceScreenCapture",
    "kTCCServiceListenEvent",
})


class AppPermissionsCheck(BaseCheck):
    """Check application permissions via the TCC database.

    Reads the user-level TCC database to identify which applications
    have been granted access to sensitive system resources like the
    camera, microphone, accessibility features, and full disk access.
    """

    check_id = "applications.app_permissions"
    name = "Application Permissions (TCC)"
    description = "Checks which apps have camera, microphone, accessibility, and disk access"
    section = "applications"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the TCC application permissions check.

        Returns:
            CheckResult with findings about granted sensitive
            permissions per application.
        """
        home_dir = os.path.expanduser("~")
        tcc_db_path = os.path.join(
            home_dir,
            "Library",
            "Application Support",
            "com.apple.TCC",
            "TCC.db",
        )

        if not os.path.exists(tcc_db_path):
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                error=(
                    "TCC database not found. The system may restrict "
                    "access to this file."
                ),
            )

        try:
            granted_permissions = self._read_tcc_database(tcc_db_path)
        except (sqlite3.Error, OSError) as exc:
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                error=(
                    f"Failed to read TCC database: {exc}. "
                    f"Full Disk Access may be required."
                ),
            )

        findings: list[Finding] = []
        permissions_by_service = self._group_by_service(granted_permissions)
        high_sensitivity_grants = []

        for service_key, apps in permissions_by_service.items():
            service_name = _TCC_SERVICES.get(service_key, service_key)
            is_high = service_key in _HIGH_SENSITIVITY_SERVICES

            if is_high:
                high_sensitivity_grants.extend(
                    {"app": app, "permission": service_name} for app in apps
                )

            findings.append(Finding(
                check_id=self.check_id,
                title=f"{service_name}: {len(apps)} app(s) granted",
                status=Status.WARNING if is_high else Status.PASS,
                severity=Severity.MEDIUM if is_high else Severity.INFO,
                description=(
                    f"{len(apps)} application(s) have {service_name} access."
                ),
                details={
                    "service": service_key,
                    "service_name": service_name,
                    "apps": apps,
                    "count": len(apps),
                },
                recommendation=(
                    f"Review apps with {service_name} access and revoke "
                    f"permissions for apps that no longer need them."
                ) if is_high else "",
            ))

        if not findings:
            findings.append(Finding(
                check_id=self.check_id,
                title="No TCC permissions granted",
                status=Status.PASS,
                severity=Severity.INFO,
                description="No applications have been granted TCC permissions.",
            ))
        else:
            # Add summary finding
            findings.insert(0, Finding(
                check_id=self.check_id,
                title="TCC permissions summary",
                status=(
                    Status.WARNING if high_sensitivity_grants else Status.PASS
                ),
                severity=(
                    Severity.MEDIUM if high_sensitivity_grants else Severity.INFO
                ),
                description=(
                    f"{len(high_sensitivity_grants)} high-sensitivity "
                    f"permission grant(s) across "
                    f"{len(permissions_by_service)} permission categories."
                ),
                details={
                    "total_categories": len(permissions_by_service),
                    "high_sensitivity_count": len(high_sensitivity_grants),
                },
                recommendation=(
                    "Regularly review and revoke unnecessary application "
                    "permissions in System Settings > Privacy & Security."
                ) if high_sensitivity_grants else "",
            ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _read_tcc_database(
        self, db_path: str,
    ) -> list[dict]:
        """Read granted permissions from the TCC database.

        Args:
            db_path: Absolute path to the TCC.db SQLite database.

        Returns:
            List of dictionaries with service, client, and auth_value
            for each granted permission.
        """
        connection = sqlite3.connect(f"file:{db_path}?mode=ro", uri=True)
        try:
            cursor = connection.cursor()
            cursor.execute(
                "SELECT service, client, auth_value "
                "FROM access WHERE auth_value = 2"
            )
            rows = cursor.fetchall()
        finally:
            connection.close()

        return [
            {
                "service": row[0],
                "client": row[1],
                "auth_value": row[2],
            }
            for row in rows
        ]

    def _group_by_service(
        self, permissions: list[dict],
    ) -> dict[str, list[str]]:
        """Group granted permissions by TCC service type.

        Args:
            permissions: List of permission dictionaries from the
                TCC database.

        Returns:
            Dictionary mapping service identifiers to lists of
            application bundle identifiers or paths.
        """
        grouped: dict[str, list[str]] = {}
        for perm in permissions:
            service = perm["service"]
            client = perm["client"]
            if service not in grouped:
                grouped[service] = []
            grouped[service].append(client)
        return grouped
