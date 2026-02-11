"""DNS configuration security check.

Examines the system's DNS resolver configuration to determine
whether secure, privacy-respecting DNS providers are in use
rather than default ISP-provided resolvers that may log queries
or be susceptible to manipulation.
"""

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command

# Well-known secure and privacy-respecting DNS providers
_SECURE_DNS_PROVIDERS: dict[str, str] = {
    "1.0.0.1": "Cloudflare",
    "1.1.1.1": "Cloudflare",
    "8.8.4.4": "Google",
    "8.8.8.8": "Google",
    "9.9.9.9": "Quad9",
    "9.9.9.10": "Quad9 (unfiltered)",
    "149.112.112.112": "Quad9",
    "208.67.220.220": "OpenDNS",
    "208.67.222.222": "OpenDNS",
    "94.140.14.14": "AdGuard",
    "94.140.15.15": "AdGuard",
    "185.228.168.9": "CleanBrowsing",
    "185.228.169.9": "CleanBrowsing",
}


class DnsConfigCheck(BaseCheck):
    """Check DNS resolver configuration for security.

    Verifies whether the system uses known secure DNS providers
    instead of ISP defaults, and reports on the full resolver
    chain from both networksetup and scutil.
    """

    check_id = "network.dns_config"
    name = "DNS Configuration"
    description = "Checks whether secure DNS providers are configured instead of ISP defaults"
    section = "network"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the DNS configuration check.

        Returns:
            CheckResult with PASS if secure DNS is configured,
            WARNING if using ISP defaults or if DNS is
            automatically assigned.
        """
        findings: list[Finding] = []

        wifi_dns = self._get_wifi_dns()
        scutil_dns = self._get_scutil_dns()

        all_servers = set(wifi_dns + scutil_dns)

        if not all_servers:
            findings.append(Finding(
                check_id=self.check_id,
                title="No DNS servers detected",
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description=(
                    "Could not determine the configured DNS servers. "
                    "The system may be using DHCP-assigned ISP defaults."
                ),
                details={
                    "wifi_dns": wifi_dns,
                    "scutil_dns": scutil_dns,
                },
                recommendation=(
                    "Configure explicit DNS servers such as 1.1.1.1 "
                    "(Cloudflare), 8.8.8.8 (Google), or 9.9.9.9 (Quad9) "
                    "in System Settings > Network > Wi-Fi > Details > DNS."
                ),
            ))
        else:
            secure_servers = {}
            insecure_servers = []

            for server in all_servers:
                provider = _SECURE_DNS_PROVIDERS.get(server)
                if provider:
                    secure_servers[server] = provider
                else:
                    insecure_servers.append(server)

            if not insecure_servers:
                providers_used = sorted(set(secure_servers.values()))
                findings.append(Finding(
                    check_id=self.check_id,
                    title="Secure DNS providers configured",
                    status=Status.PASS,
                    severity=Severity.INFO,
                    description=(
                        f"All DNS servers belong to known secure providers: "
                        f"{', '.join(providers_used)}."
                    ),
                    details={
                        "secure_servers": secure_servers,
                        "wifi_dns": wifi_dns,
                        "scutil_dns": scutil_dns,
                    },
                ))
            elif secure_servers:
                findings.append(Finding(
                    check_id=self.check_id,
                    title="Mixed DNS configuration detected",
                    status=Status.WARNING,
                    severity=Severity.LOW,
                    description=(
                        "Some DNS servers are from known secure providers, "
                        "but others may be ISP-assigned defaults."
                    ),
                    details={
                        "secure_servers": secure_servers,
                        "unknown_servers": insecure_servers,
                        "wifi_dns": wifi_dns,
                        "scutil_dns": scutil_dns,
                    },
                    recommendation=(
                        "Replace unknown DNS servers with a secure provider "
                        "such as 1.1.1.1, 8.8.8.8, or 9.9.9.9."
                    ),
                ))
            else:
                findings.append(Finding(
                    check_id=self.check_id,
                    title="No secure DNS providers detected",
                    status=Status.WARNING,
                    severity=Severity.MEDIUM,
                    description=(
                        "DNS servers do not match any known secure providers. "
                        "ISP-provided resolvers may log queries or be "
                        "susceptible to DNS spoofing."
                    ),
                    details={
                        "unknown_servers": insecure_servers,
                        "wifi_dns": wifi_dns,
                        "scutil_dns": scutil_dns,
                    },
                    recommendation=(
                        "Configure secure DNS servers such as 1.1.1.1 "
                        "(Cloudflare), 8.8.8.8 (Google), or 9.9.9.9 "
                        "(Quad9) in System Settings > Network > Wi-Fi > "
                        "Details > DNS."
                    ),
                ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _get_wifi_dns(self) -> list[str]:
        """Retrieve DNS servers configured for the Wi-Fi interface.

        Returns:
            List of DNS server IP addresses, empty if unavailable.
        """
        result = run_command(["networksetup", "-getdnsservers", "Wi-Fi"])

        if not result.success:
            return []

        # "There aren't any DNS Servers set on Wi-Fi" means DHCP defaults
        if "aren't any" in result.stdout.lower():
            return []

        servers = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if line and not line.startswith("There"):
                servers.append(line)

        return servers

    def _get_scutil_dns(self) -> list[str]:
        """Retrieve DNS servers from the system resolver configuration.

        Returns:
            List of DNS server IP addresses from all resolver entries.
        """
        result = run_command(["scutil", "--dns"])

        if not result.success:
            return []

        servers = []
        for line in result.stdout.splitlines():
            line = line.strip()
            if line.startswith("nameserver[") and ":" in line:
                # Format: "nameserver[0] : 1.1.1.1"
                server = line.split(":", 1)[1].strip()
                if server and server not in servers:
                    servers.append(server)

        return servers
