"""Open listening ports security check.

Discovers all listening network ports and identifies the processes
bound to them, flagging unexpected or suspicious listeners that
could indicate unauthorized services or malware.
"""

import re

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command

# Processes commonly expected to listen on macOS
_KNOWN_SAFE_PROCESSES = frozenset({
    "airplayd",
    "apsd",
    "bluetoothd",
    "configd",
    "controlce",
    "coreaudiod",
    "coreduetd",
    "familycontrols",
    "launchd",
    "mDNSResponder",
    "rapportd",
    "sharingd",
    "systemstats",
    "UserEventAgent",
    "WiFiAgent",
    "ControlCenter",
    "AirPlayXPCHelper",
})

# Pattern to parse lsof LISTEN lines
_LSOF_LINE_RE = re.compile(
    r"^(\S+)\s+(\d+)\s+\S+\s+\S+\s+(IPv[46])\s+\S+\s+\S+\s+"
    r"(TCP|UDP)\s+(\S+):(\d+|\*)\s+\(LISTEN\)",
)


class OpenPortsCheck(BaseCheck):
    """Check for open listening ports on the system.

    Enumerates all TCP and UDP ports in LISTEN state, identifies the
    owning process, and flags any ports not belonging to well-known
    safe macOS system services.
    """

    check_id = "network.open_ports"
    name = "Open Listening Ports"
    description = "Checks for unexpected listening ports that may indicate unauthorized services"
    section = "network"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the open ports check.

        Returns:
            CheckResult with findings describing each listening port,
            PASS if only expected services are listening, WARNING or
            FAIL for suspicious listeners.
        """
        result = run_command(["lsof", "-i", "-nP", "+c0"])

        if not result.success:
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                error=f"Failed to list open ports: {result.stderr}",
            )

        listeners = self._parse_listeners(result.stdout)
        findings: list[Finding] = []

        if not listeners:
            findings.append(Finding(
                check_id=self.check_id,
                title="No listening ports detected",
                status=Status.PASS,
                severity=Severity.INFO,
                description="No TCP or UDP ports are currently in LISTEN state.",
            ))
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                findings=findings,
            )

        unexpected = []
        for entry in listeners:
            if entry["process"] not in _KNOWN_SAFE_PROCESSES:
                unexpected.append(entry)

        if unexpected:
            details_list = [
                {
                    "process": e["process"],
                    "pid": e["pid"],
                    "protocol": e["protocol"],
                    "address": e["address"],
                    "port": e["port"],
                }
                for e in unexpected
            ]
            findings.append(Finding(
                check_id=self.check_id,
                title=f"{len(unexpected)} unexpected listening port(s) found",
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description=(
                    "One or more processes are listening on network ports "
                    "that are not part of the known safe macOS services list."
                ),
                details={
                    "unexpected_listeners": details_list,
                    "total_listeners": len(listeners),
                },
                recommendation=(
                    "Review the listed processes and disable any services "
                    "that are not needed. Use 'lsof -i -nP +c0' to investigate."
                ),
            ))
        else:
            findings.append(Finding(
                check_id=self.check_id,
                title="All listening ports belong to known system services",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    f"{len(listeners)} listening port(s) detected, all from "
                    "recognized macOS system processes."
                ),
                details={"total_listeners": len(listeners)},
            ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _parse_listeners(self, output: str) -> list[dict]:
        """Parse lsof output for LISTEN entries.

        Args:
            output: Raw stdout from the lsof command.

        Returns:
            List of dicts with process, pid, protocol, address, and port.
        """
        listeners: list[dict] = []
        seen: set[tuple] = set()

        for line in output.splitlines():
            if "LISTEN" not in line:
                continue

            match = _LSOF_LINE_RE.match(line)
            if match:
                process = match.group(1)
                pid = match.group(2)
                protocol = match.group(4)
                address = match.group(5)
                port = match.group(6)
            else:
                parts = line.split()
                if len(parts) < 10:
                    continue
                process = parts[0]
                pid = parts[1]
                protocol = parts[7] if len(parts) > 7 else "TCP"
                name_field = parts[8] if len(parts) > 8 else ""
                if ":" in name_field:
                    address, port = name_field.rsplit(":", 1)
                else:
                    address = "*"
                    port = name_field

            key = (process, pid, port, protocol)
            if key not in seen:
                seen.add(key)
                listeners.append({
                    "process": process,
                    "pid": pid,
                    "protocol": protocol,
                    "address": address,
                    "port": port,
                })

        return listeners
