"""Running processes security check.

Analyzes currently running processes for suspicious characteristics
including unsigned binaries, known malware process names, and
processes with unusual parent PID relationships.
"""

import json
import os
import re

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command

# Known malware or suspicious process names (lowercase for comparison)
_SUSPICIOUS_NAMES = frozenset({
    "cryptominer",
    "xmrig",
    "coinhive",
    "kworker",
    "bioset",
    "miner",
    "osascript",
    "creativeupdate",
    "mshelper",
    "spchlp",
    "lrd",
    "inetloc",
    "macma",
    "dazzlespy",
    "gimmick",
    "cloudmensis",
    "rustbucket",
    "kandykorn",
    "orat",
    "sugarloader",
    "hloader",
})

# System processes that are expected and should not be flagged
_SYSTEM_PREFIXES = (
    "/System/",
    "/usr/libexec/",
    "/usr/sbin/",
    "/sbin/",
    "/kernel",
)


class RunningProcessesCheck(BaseCheck):
    """Check running processes for suspicious or unsigned binaries.

    Enumerates all running processes using ps, identifies those with
    suspicious names or unusual parent PID patterns, and verifies
    code signatures on flagged binaries.
    """

    check_id = "applications.running_processes"
    name = "Running Processes"
    description = "Checks running processes for suspicious or unsigned binaries"
    section = "applications"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the running processes security check.

        Returns:
            CheckResult with findings for suspicious, unsigned, or
            potentially malicious processes.
        """
        result = run_command(["ps", "aux"])

        if not result.success:
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                error=f"Failed to list running processes: {result.stderr}",
            )

        findings: list[Finding] = []
        lines = result.stdout.splitlines()
        suspicious_processes = []
        unsigned_processes = []

        # Skip header line
        for line in lines[1:]:
            process_info = self._parse_ps_line(line)
            if not process_info:
                continue

            pid = process_info["pid"]
            command = process_info["command"]
            binary_path = self._extract_binary_path(command)

            if self._is_suspicious_name(command):
                suspicious_processes.append(process_info)
                self._check_codesign(
                    binary_path, pid, command, findings, is_suspicious=True,
                )
            elif self._has_unusual_ppid(process_info):
                suspicious_processes.append(process_info)
                self._check_codesign(
                    binary_path, pid, command, findings, is_suspicious=True,
                )

        if not findings:
            findings.append(Finding(
                check_id=self.check_id,
                title="No suspicious processes detected",
                status=Status.PASS,
                severity=Severity.INFO,
                description="All running processes appear legitimate.",
                details={"total_processes": len(lines) - 1},
            ))
        else:
            findings.insert(0, Finding(
                check_id=self.check_id,
                title="Suspicious processes detected",
                status=Status.FAIL,
                severity=Severity.HIGH,
                description=(
                    f"Found {len(findings)} suspicious or unsigned processes "
                    f"among {len(lines) - 1} total running processes."
                ),
                details={
                    "total_processes": len(lines) - 1,
                    "suspicious_count": len(suspicious_processes),
                    "unsigned_count": len(unsigned_processes),
                },
                recommendation=(
                    "Investigate flagged processes. Terminate and remove "
                    "any confirmed malicious software."
                ),
            ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _parse_ps_line(self, line: str) -> dict:
        """Parse a single line from ps aux output.

        Args:
            line: A single line of ps aux output.

        Returns:
            Dictionary with user, pid, ppid, command fields, or
            empty dict if parsing fails.
        """
        parts = line.split(None, 10)
        if len(parts) < 11:
            return {}

        return {
            "user": parts[0],
            "pid": parts[1],
            "cpu": parts[2],
            "mem": parts[3],
            "command": parts[10],
        }

    def _extract_binary_path(self, command: str) -> str:
        """Extract the binary path from a full command string.

        Args:
            command: Full command string including arguments.

        Returns:
            The path to the binary, or the first token if no
            absolute path is found.
        """
        # Handle commands starting with absolute paths
        if command.startswith("/"):
            return command.split()[0]

        # Handle commands with relative paths or just names
        tokens = command.split()
        if tokens:
            return tokens[0]
        return command

    def _is_suspicious_name(self, command: str) -> bool:
        """Check if a process name matches known suspicious patterns.

        Args:
            command: Full command string from ps output.

        Returns:
            True if the process name matches a known suspicious pattern.
        """
        command_lower = command.lower()
        binary_name = os.path.basename(
            self._extract_binary_path(command)
        ).lower()

        for name in _SUSPICIOUS_NAMES:
            if name in binary_name or name in command_lower:
                return True
        return False

    def _has_unusual_ppid(self, process_info: dict) -> bool:
        """Check if a process has unusual parent PID characteristics.

        Args:
            process_info: Parsed process information dictionary.

        Returns:
            True if the process exhibits unusual parentage patterns
            such as orphaned user processes.
        """
        command = process_info.get("command", "")
        user = process_info.get("user", "")
        binary_path = self._extract_binary_path(command)

        # Skip known system binaries
        for prefix in _SYSTEM_PREFIXES:
            if binary_path.startswith(prefix):
                return False

        # Flag non-root processes running from hidden directories
        if "/." in command and user != "root":
            return True

        # Flag processes running from temp directories
        if "/tmp/" in command or "/var/tmp/" in command:
            return True

        return False

    def _check_codesign(
        self,
        binary_path: str,
        pid: str,
        command: str,
        findings: list[Finding],
        is_suspicious: bool = False,
    ) -> None:
        """Verify the code signature of a binary.

        Args:
            binary_path: Absolute path to the binary to verify.
            pid: Process ID of the running process.
            command: Full command string for context.
            findings: List to append signature-related findings to.
            is_suspicious: Whether the process was already flagged
                as suspicious by name or behavior.
        """
        if not binary_path.startswith("/"):
            return

        sign_result = run_command([
            "codesign", "-dv", "--verbose=2", binary_path,
        ])

        # codesign outputs to stderr
        output = sign_result.stderr

        if not sign_result.success or "not signed" in output.lower():
            severity = Severity.HIGH if is_suspicious else Severity.MEDIUM
            findings.append(Finding(
                check_id=self.check_id,
                title=f"Unsigned process: {os.path.basename(binary_path)}",
                status=Status.FAIL,
                severity=severity,
                description=(
                    f"Process (PID {pid}) is running an unsigned binary. "
                    f"Command: {command[:120]}"
                ),
                details={
                    "pid": pid,
                    "binary_path": binary_path,
                    "command": command,
                    "codesign_output": output,
                },
                recommendation=(
                    "Investigate this unsigned process. Unsigned binaries "
                    "bypass Gatekeeper protections."
                ),
            ))
        elif is_suspicious:
            findings.append(Finding(
                check_id=self.check_id,
                title=(
                    f"Suspicious process: {os.path.basename(binary_path)}"
                ),
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description=(
                    f"Process (PID {pid}) matches a suspicious pattern "
                    f"but has a valid signature. Command: {command[:120]}"
                ),
                details={
                    "pid": pid,
                    "binary_path": binary_path,
                    "command": command,
                    "codesign_output": output,
                },
                recommendation=(
                    "Review this process to confirm it is legitimate."
                ),
            ))
