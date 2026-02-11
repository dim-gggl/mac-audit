"""Privacy and data protection section scanner.

Groups all privacy-related security checks including exposed
credentials, SSH configuration, browser security, keychain
status, and sensitive file permissions into a single scannable
section.
"""

from mac_audit.checks.privacy.browser_security import BrowserSecurityCheck
from mac_audit.checks.privacy.exposed_credentials import ExposedCredentialsCheck
from mac_audit.checks.privacy.keychain_status import KeychainStatusCheck
from mac_audit.checks.privacy.sensitive_files import SensitiveFilesCheck
from mac_audit.checks.privacy.ssh_config import SshConfigCheck
from mac_audit.core.registry import register_scanner
from mac_audit.scanners.base import BaseScanner


@register_scanner
class PrivacyScanner(BaseScanner):
    """Scanner for privacy and data protection security checks.

    Covers credential exposure, SSH key management, browser privacy
    settings, Keychain security, and sensitive file permissions to
    ensure private data is protected from unauthorized access.
    """

    section_id = "privacy"
    section_name = "Privacy & Data Protection"
    checks = [
        ExposedCredentialsCheck,
        SshConfigCheck,
        BrowserSecurityCheck,
        KeychainStatusCheck,
        SensitiveFilesCheck,
    ]
