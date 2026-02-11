"""System configuration section scanner.

Groups all system-level security checks including SIP, Gatekeeper,
FileVault, automatic updates, screen lock, remote access, and
firmware security into a single scannable section.
"""

from mac_audit.checks.system.auto_updates import AutoUpdatesCheck
from mac_audit.checks.system.filevault import FileVaultCheck
from mac_audit.checks.system.firmware_security import FirmwareSecurityCheck
from mac_audit.checks.system.gatekeeper import GatekeeperCheck
from mac_audit.checks.system.remote_access import RemoteAccessCheck
from mac_audit.checks.system.screen_lock import ScreenLockCheck
from mac_audit.checks.system.sip_status import SipStatusCheck
from mac_audit.core.registry import register_scanner
from mac_audit.scanners.base import BaseScanner


@register_scanner
class SystemScanner(BaseScanner):
    """Scanner for system configuration security checks.

    Covers core macOS security features that control system integrity,
    encryption, update behavior, access controls, and hardware security.
    """

    section_id = "system"
    section_name = "System Configuration"
    checks = [
        SipStatusCheck,
        GatekeeperCheck,
        FileVaultCheck,
        AutoUpdatesCheck,
        ScreenLockCheck,
        RemoteAccessCheck,
        FirmwareSecurityCheck,
    ]
