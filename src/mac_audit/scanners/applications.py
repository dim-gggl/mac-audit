"""Applications section scanner.

Groups all application-level security checks including process
analysis, installation verification, permissions audit, legacy
software detection, and Homebrew health into a single section.
"""

from mac_audit.checks.applications.app_permissions import AppPermissionsCheck
from mac_audit.checks.applications.brew_audit import BrewAuditCheck
from mac_audit.checks.applications.installed_apps import InstalledAppsCheck
from mac_audit.checks.applications.legacy_software import LegacySoftwareCheck
from mac_audit.checks.applications.running_processes import RunningProcessesCheck
from mac_audit.core.registry import register_scanner
from mac_audit.scanners.base import BaseScanner


@register_scanner
class ApplicationsScanner(BaseScanner):
    """Scanner for application security checks.

    Covers running process analysis, installed application verification,
    TCC permission auditing, legacy software detection, and Homebrew
    package health.
    """

    section_id = "applications"
    section_name = "Applications"
    checks = [
        RunningProcessesCheck,
        InstalledAppsCheck,
        AppPermissionsCheck,
        LegacySoftwareCheck,
        BrewAuditCheck,
    ]
