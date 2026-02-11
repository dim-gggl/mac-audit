"""ARP table security check.

Examines the system ARP cache for anomalies such as duplicate
MAC addresses mapped to different IP addresses, which may
indicate ARP spoofing attacks on the local network.
"""

import re

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command

# Pattern to parse arp -a output lines
# Format: hostname (ip) at mac on iface ifscope [ethernet]
_ARP_LINE_RE = re.compile(
    r"^\S+\s+\(([^)]+)\)\s+at\s+([0-9a-f:]+)\s+on\s+(\S+)",
)


class ArpTableCheck(BaseCheck):
    """Check ARP cache for signs of ARP spoofing.

    Parses the system ARP table looking for duplicate MAC addresses
    bound to different IP addresses, which is a strong indicator of
    ARP spoofing or man-in-the-middle attacks on the local network.
    """

    check_id = "network.arp_table"
    name = "ARP Table Analysis"
    description = "Examines the ARP cache for duplicate MACs indicating potential ARP spoofing"
    section = "network"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the ARP table check.

        Returns:
            CheckResult with FAIL if duplicate MACs are found across
            different IPs, PASS if the ARP table appears clean.
        """
        result = run_command(["arp", "-a"])

        if not result.success:
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                error=f"Failed to read ARP table: {result.stderr}",
            )

        entries = self._parse_arp_table(result.stdout)
        findings: list[Finding] = []

        if not entries:
            findings.append(Finding(
                check_id=self.check_id,
                title="ARP table is empty",
                status=Status.PASS,
                severity=Severity.INFO,
                description="No ARP entries found in the cache.",
            ))
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                findings=findings,
            )

        duplicates = self._find_duplicate_macs(entries)

        if duplicates:
            dup_details = []
            for mac, ips in duplicates.items():
                dup_details.append({
                    "mac_address": mac,
                    "ip_addresses": ips,
                })

            findings.append(Finding(
                check_id=self.check_id,
                title=f"{len(duplicates)} duplicate MAC address(es) detected",
                status=Status.FAIL,
                severity=Severity.HIGH,
                description=(
                    "One or more MAC addresses are associated with multiple "
                    "IP addresses in the ARP cache. This may indicate an ARP "
                    "spoofing or man-in-the-middle attack on the local network."
                ),
                details={
                    "duplicates": dup_details,
                    "total_entries": len(entries),
                },
                recommendation=(
                    "Investigate the flagged MAC addresses. Verify the "
                    "network for unauthorized devices. Consider using "
                    "static ARP entries for critical hosts or enabling "
                    "ARP spoofing detection on the network switch."
                ),
            ))
        else:
            findings.append(Finding(
                check_id=self.check_id,
                title="ARP table appears clean",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    f"Examined {len(entries)} ARP entries. No duplicate MAC "
                    "addresses found across different IPs."
                ),
                details={"total_entries": len(entries)},
            ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _parse_arp_table(self, output: str) -> list[dict]:
        """Parse arp -a output into structured entries.

        Args:
            output: Raw stdout from the arp command.

        Returns:
            List of dicts with ip, mac, and interface for each entry.
        """
        entries: list[dict] = []

        for line in output.splitlines():
            match = _ARP_LINE_RE.match(line.strip())
            if not match:
                continue

            ip_addr = match.group(1)
            mac_addr = match.group(2)
            interface = match.group(3)

            # Skip incomplete entries (ff:ff:ff:ff:ff:ff is broadcast)
            if mac_addr in ("(incomplete)", "ff:ff:ff:ff:ff:ff"):
                continue

            entries.append({
                "ip": ip_addr,
                "mac": mac_addr,
                "interface": interface,
            })

        return entries

    def _find_duplicate_macs(self, entries: list[dict]) -> dict[str, list[str]]:
        """Find MAC addresses that appear with multiple IPs.

        Args:
            entries: Parsed ARP table entries.

        Returns:
            Dictionary mapping duplicate MAC addresses to their
            associated IP addresses. Only includes MACs with more
            than one distinct IP.
        """
        mac_to_ips: dict[str, list[str]] = {}

        for entry in entries:
            mac = entry["mac"]
            ip = entry["ip"]
            if mac not in mac_to_ips:
                mac_to_ips[mac] = []
            if ip not in mac_to_ips[mac]:
                mac_to_ips[mac].append(ip)

        return {
            mac: ips for mac, ips in mac_to_ips.items() if len(ips) > 1
        }
