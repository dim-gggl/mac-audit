"""Persistence and startup items section scanner.

Groups all persistence-related security checks including launch
agents, launch daemons, login items, cron jobs, and kernel
extensions into a single scannable section.
"""

from mac_audit.checks.persistence.cron_jobs import CronJobsCheck
from mac_audit.checks.persistence.kernel_extensions import KernelExtensionsCheck
from mac_audit.checks.persistence.launch_agents import LaunchAgentsCheck
from mac_audit.checks.persistence.launch_daemons import LaunchDaemonsCheck
from mac_audit.checks.persistence.login_items import LoginItemsCheck
from mac_audit.core.registry import register_scanner
from mac_audit.scanners.base import BaseScanner


@register_scanner
class PersistenceScanner(BaseScanner):
    """Scanner for persistence and startup items security checks.

    Covers macOS persistence mechanisms including launchd agents
    and daemons, login items, cron jobs, and kernel/system
    extensions that could be used for unauthorized persistence.
    """

    section_id = "persistence"
    section_name = "Persistence & Startup Items"
    checks = [
        LaunchAgentsCheck,
        LaunchDaemonsCheck,
        LoginItemsCheck,
        CronJobsCheck,
        KernelExtensionsCheck,
    ]
