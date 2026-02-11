"""Wi-Fi security configuration check.

Examines the current wireless network connection to verify that
a strong encryption protocol is in use, flagging weak or absent
encryption that could expose network traffic to eavesdropping.
"""

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command

# Encryption types grouped by security level
_STRONG_ENCRYPTION = frozenset({"WPA3", "WPA3 Personal", "WPA3 Enterprise"})
_ACCEPTABLE_ENCRYPTION = frozenset({
    "WPA2",
    "WPA2 Personal",
    "WPA2 Enterprise",
    "WPA2/WPA3",
    "WPA/WPA2 Personal",
})
_WEAK_ENCRYPTION = frozenset({"WPA", "WEP"})


class WifiSecurityCheck(BaseCheck):
    """Check the encryption strength of the current Wi-Fi connection.

    Evaluates the wireless security protocol used by the currently
    connected network and flags weak encryption or open networks
    that leave traffic vulnerable to interception.
    """

    check_id = "network.wifi_security"
    name = "Wi-Fi Security"
    description = "Checks Wi-Fi encryption protocol strength for the current connection"
    section = "network"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the Wi-Fi security check.

        Returns:
            CheckResult with PASS for WPA3/WPA2, WARNING for WPA/WEP,
            FAIL for open or no encryption.
        """
        result = run_command(["networksetup", "-getinfo", "Wi-Fi"])

        if not result.success:
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                error=f"Failed to query Wi-Fi info: {result.stderr}",
            )

        info = self._parse_wifi_info(result.stdout)
        findings: list[Finding] = []

        if not info.get("ip_address") or info["ip_address"] == "none":
            findings.append(Finding(
                check_id=self.check_id,
                title="Wi-Fi is not connected",
                status=Status.PASS,
                severity=Severity.INFO,
                description="No active Wi-Fi connection detected.",
                details=info,
            ))
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                findings=findings,
            )

        # Retrieve the security type via airport command
        security_type = self._get_security_type()

        if not security_type:
            findings.append(Finding(
                check_id=self.check_id,
                title="Could not determine Wi-Fi encryption type",
                status=Status.WARNING,
                severity=Severity.LOW,
                description=(
                    "The Wi-Fi security protocol could not be determined. "
                    "Manual verification is recommended."
                ),
                details=info,
                recommendation=(
                    "Check Wi-Fi security settings manually in "
                    "System Settings > Network > Wi-Fi."
                ),
            ))
        elif security_type in _STRONG_ENCRYPTION:
            findings.append(Finding(
                check_id=self.check_id,
                title=f"Wi-Fi using strong encryption ({security_type})",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    f"The current Wi-Fi connection uses {security_type}, "
                    "which provides strong protection against eavesdropping."
                ),
                details={**info, "security_type": security_type},
            ))
        elif security_type in _ACCEPTABLE_ENCRYPTION:
            findings.append(Finding(
                check_id=self.check_id,
                title=f"Wi-Fi using acceptable encryption ({security_type})",
                status=Status.PASS,
                severity=Severity.LOW,
                description=(
                    f"The current Wi-Fi connection uses {security_type}. "
                    "This is acceptable but WPA3 is preferred."
                ),
                details={**info, "security_type": security_type},
                recommendation=(
                    "Consider upgrading to a WPA3-capable router for "
                    "stronger wireless security."
                ),
            ))
        elif security_type in _WEAK_ENCRYPTION:
            findings.append(Finding(
                check_id=self.check_id,
                title=f"Wi-Fi using weak encryption ({security_type})",
                status=Status.WARNING,
                severity=Severity.HIGH,
                description=(
                    f"The current Wi-Fi connection uses {security_type}, "
                    "which has known vulnerabilities and can be cracked."
                ),
                details={**info, "security_type": security_type},
                recommendation=(
                    "Switch to a network using WPA2 or WPA3 encryption. "
                    "Upgrade the router firmware or replace the router."
                ),
            ))
        elif security_type.lower() in ("none", "open"):
            findings.append(Finding(
                check_id=self.check_id,
                title="Wi-Fi connection has no encryption",
                status=Status.FAIL,
                severity=Severity.CRITICAL,
                description=(
                    "The current Wi-Fi connection is open (unencrypted). "
                    "All traffic is visible to anyone within radio range."
                ),
                details={**info, "security_type": security_type},
                recommendation=(
                    "Disconnect from this network immediately. Use a VPN "
                    "if you must connect to open networks, or switch to "
                    "a WPA2/WPA3 secured network."
                ),
            ))
        else:
            findings.append(Finding(
                check_id=self.check_id,
                title=f"Unknown Wi-Fi encryption type: {security_type}",
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description=(
                    f"The Wi-Fi security protocol '{security_type}' is not "
                    "in the known list. Manual verification is recommended."
                ),
                details={**info, "security_type": security_type},
                recommendation=(
                    "Verify Wi-Fi security settings manually and ensure "
                    "WPA2 or WPA3 is in use."
                ),
            ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _parse_wifi_info(self, output: str) -> dict:
        """Parse networksetup -getinfo output into a dictionary.

        Args:
            output: Raw stdout from the networksetup command.

        Returns:
            Dictionary of Wi-Fi configuration key-value pairs.
        """
        info: dict = {}
        for line in output.splitlines():
            if ":" in line:
                key, _, value = line.partition(":")
                key = key.strip().lower().replace(" ", "_")
                info[key] = value.strip()
        return info

    def _get_security_type(self) -> str:
        """Retrieve the Wi-Fi security type from the airport utility.

        Returns:
            The security type string, or empty if unavailable.
        """
        # macOS airport utility path
        airport_path = (
            "/System/Library/PrivateFrameworks/Apple80211.framework"
            "/Versions/Current/Resources/airport"
        )
        result = run_command([airport_path, "-I"])

        if not result.success:
            return ""

        for line in result.stdout.splitlines():
            line = line.strip()
            if line.startswith("link auth:"):
                return line.split(":", 1)[1].strip()

        return ""
