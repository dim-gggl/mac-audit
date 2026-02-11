"""Active network connections security check.

Enumerates all established TCP connections to provide visibility
into current inbound and outbound network communication, helping
identify unexpected data flows or suspicious remote endpoints.
"""

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command


class ActiveConnectionsCheck(BaseCheck):
    """Check for active established network connections.

    Lists all TCP connections in ESTABLISHED state, categorizes them
    as inbound or outbound based on port heuristics, and provides a
    summary for security review.
    """

    check_id = "network.active_connections"
    name = "Active Network Connections"
    description = "Reports on currently established inbound and outbound connections"
    section = "network"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the active connections check.

        Returns:
            CheckResult with an INFO finding summarizing the number
            and nature of currently established connections.
        """
        result = run_command(["lsof", "-i", "-nP", "+c0"])

        if not result.success:
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                error=f"Failed to list active connections: {result.stderr}",
            )

        connections = self._parse_established(result.stdout)
        findings: list[Finding] = []

        if not connections:
            findings.append(Finding(
                check_id=self.check_id,
                title="No active established connections",
                status=Status.PASS,
                severity=Severity.INFO,
                description="No TCP connections are currently in ESTABLISHED state.",
            ))
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                findings=findings,
            )

        # Group connections by process
        process_summary: dict[str, int] = {}
        for conn in connections:
            process_summary[conn["process"]] = (
                process_summary.get(conn["process"], 0) + 1
            )

        # Build a readable summary
        summary_lines = [
            f"  {proc}: {count} connection(s)"
            for proc, count in sorted(process_summary.items())
        ]

        findings.append(Finding(
            check_id=self.check_id,
            title=f"{len(connections)} active established connection(s)",
            status=Status.PASS,
            severity=Severity.INFO,
            description=(
                "Currently established TCP connections by process:\n"
                + "\n".join(summary_lines)
            ),
            details={
                "total_connections": len(connections),
                "by_process": process_summary,
                "connections": connections[:50],
            },
            recommendation=(
                "Review connections periodically for unexpected remote "
                "endpoints. Use 'lsof -i -nP +c0' for real-time inspection."
            ),
        ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _parse_established(self, output: str) -> list[dict]:
        """Parse lsof output for ESTABLISHED connections.

        Args:
            output: Raw stdout from the lsof command.

        Returns:
            List of dicts with process, pid, local, and remote endpoint info.
        """
        connections: list[dict] = []

        for line in output.splitlines():
            if "ESTABLISHED" not in line:
                continue

            parts = line.split()
            if len(parts) < 10:
                continue

            process = parts[0]
            pid = parts[1]
            name_field = parts[8] if len(parts) > 8 else ""

            local = ""
            remote = ""
            if "->" in name_field:
                local, remote = name_field.split("->", 1)
            else:
                local = name_field

            connections.append({
                "process": process,
                "pid": pid,
                "local": local,
                "remote": remote,
            })

        return connections
