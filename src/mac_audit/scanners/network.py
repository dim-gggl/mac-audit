"""Network security section scanner.

Groups all network-level security checks including open ports,
active connections, DNS configuration, Wi-Fi security, sharing
services, VPN status, and ARP table analysis into a single
scannable section.
"""

from mac_audit.checks.network.active_connections import ActiveConnectionsCheck
from mac_audit.checks.network.arp_table import ArpTableCheck
from mac_audit.checks.network.dns_config import DnsConfigCheck
from mac_audit.checks.network.open_ports import OpenPortsCheck
from mac_audit.checks.network.sharing_services import SharingServicesCheck
from mac_audit.checks.network.vpn_status import VpnStatusCheck
from mac_audit.checks.network.wifi_security import WifiSecurityCheck
from mac_audit.core.registry import register_scanner
from mac_audit.scanners.base import BaseScanner


@register_scanner
class NetworkScanner(BaseScanner):
    """Scanner for network security checks.

    Covers network configuration, open ports, active connections,
    DNS resolver settings, wireless encryption, sharing services,
    VPN availability, and ARP cache integrity.
    """

    section_id = "network"
    section_name = "Network Security"
    checks = [
        OpenPortsCheck,
        ActiveConnectionsCheck,
        DnsConfigCheck,
        WifiSecurityCheck,
        SharingServicesCheck,
        VpnStatusCheck,
        ArpTableCheck,
    ]
