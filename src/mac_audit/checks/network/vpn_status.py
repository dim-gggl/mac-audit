"""VPN configuration and status check.

Examines the system's VPN configurations to provide visibility
into available VPN profiles and their connection state, helping
verify that network traffic can be routed through encrypted
tunnels when needed.
"""

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command


class VpnStatusCheck(BaseCheck):
    """Check VPN configurations and connection status.

    Lists all VPN profiles registered with the system network
    configuration and reports their current connection state,
    providing an overview of available secure tunneling options.
    """

    check_id = "network.vpn_status"
    name = "VPN Status"
    description = "Lists VPN configurations and their current connection status"
    section = "network"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the VPN status check.

        Returns:
            CheckResult with INFO findings listing VPN configurations
            and whether any are currently connected.
        """
        result = run_command(["scutil", "--nc", "list"])

        if not result.success:
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                error=f"Failed to query VPN configurations: {result.stderr}",
            )

        vpn_configs = self._parse_vpn_list(result.stdout)
        findings: list[Finding] = []

        if not vpn_configs:
            findings.append(Finding(
                check_id=self.check_id,
                title="No VPN configurations found",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    "No VPN profiles are configured on this system. "
                    "Consider setting up a VPN for secure browsing on "
                    "untrusted networks."
                ),
                recommendation=(
                    "Configure a VPN in System Settings > Network > VPN, "
                    "or install a VPN client application for encrypted "
                    "network traffic on public networks."
                ),
            ))
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                findings=findings,
            )

        connected = [c for c in vpn_configs if c["status"] == "Connected"]
        disconnected = [c for c in vpn_configs if c["status"] != "Connected"]

        if connected:
            names = ", ".join(c["name"] for c in connected)
            findings.append(Finding(
                check_id=self.check_id,
                title=f"VPN connected: {names}",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    f"{len(connected)} VPN connection(s) currently active. "
                    "Network traffic is being routed through an encrypted "
                    "tunnel."
                ),
                details={
                    "connected_vpns": connected,
                    "total_configs": len(vpn_configs),
                },
            ))

        if disconnected:
            names = ", ".join(c["name"] for c in disconnected)
            findings.append(Finding(
                check_id=self.check_id,
                title=f"{len(disconnected)} VPN profile(s) available but not connected",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    f"Available VPN profiles: {names}. These can be "
                    "activated when secure network access is needed."
                ),
                details={
                    "disconnected_vpns": disconnected,
                    "total_configs": len(vpn_configs),
                },
            ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _parse_vpn_list(self, output: str) -> list[dict]:
        """Parse the scutil --nc list output into VPN configurations.

        Args:
            output: Raw stdout from the scutil command.

        Returns:
            List of dicts with name, status, and vpn_type for each profile.
        """
        vpn_configs: list[dict] = []

        for line in output.splitlines():
            line = line.strip()
            if not line:
                continue

            # Lines look like:
            # * (Connected)      XXXXXXXX-... IPSec    "VPN Name"
            # * (Disconnected)   XXXXXXXX-... IPSec    "VPN Name"
            status = ""
            if "(Connected)" in line:
                status = "Connected"
            elif "(Disconnected)" in line:
                status = "Disconnected"
            else:
                # Skip header or unrecognized lines
                continue

            # Extract the VPN name from quotes
            name = ""
            if '"' in line:
                parts = line.split('"')
                if len(parts) >= 2:
                    name = parts[1]

            # Extract the VPN type (IPSec, IKEv2, L2TP, etc.)
            vpn_type = ""
            tokens = line.split()
            for token in tokens:
                if token in ("IPSec", "IKEv2", "L2TP", "PPTP", "VPN"):
                    vpn_type = token
                    break

            if name:
                vpn_configs.append({
                    "name": name,
                    "status": status,
                    "vpn_type": vpn_type,
                })

        return vpn_configs
