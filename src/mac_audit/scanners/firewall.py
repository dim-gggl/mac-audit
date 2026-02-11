"""Firewall and network filtering section scanner.

Groups all firewall-related security checks including the
Application Layer Firewall, stealth mode, and packet filter
rules into a single scannable section.
"""

from mac_audit.checks.firewall.alf_status import AlfStatusCheck
from mac_audit.checks.firewall.pf_rules import PfRulesCheck
from mac_audit.checks.firewall.stealth_mode import StealthModeCheck
from mac_audit.core.registry import register_scanner
from mac_audit.scanners.base import BaseScanner


@register_scanner
class FirewallScanner(BaseScanner):
    """Scanner for firewall and network filtering security checks.

    Covers the macOS Application Layer Firewall configuration,
    stealth mode settings, and BSD-level packet filter rules.
    """

    section_id = "firewall"
    section_name = "Firewall & Network Filtering"
    checks = [
        AlfStatusCheck,
        StealthModeCheck,
        PfRulesCheck,
    ]
