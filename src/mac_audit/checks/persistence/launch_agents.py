"""Launch agents persistence check.

Scans user-level and system-wide LaunchAgents directories for
plist files, identifies non-Apple agents, and flags any with
suspicious or unsigned program paths that could indicate
unauthorized persistence mechanisms.
"""

from pathlib import Path

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.plist import read_plist

_APPLE_PREFIXES = ("com.apple.", "com.Apple.")

_SUSPICIOUS_PATH_FRAGMENTS = (
    "/tmp/",
    "/var/tmp/",
    "/Users/Shared/",
    "/private/tmp/",
    ".hidden",
)


class LaunchAgentsCheck(BaseCheck):
    """Check for non-Apple and suspicious launch agents.

    Launch agents run in the user context at login and are a common
    persistence mechanism for both legitimate software and malware.
    This check scans both the user-level and system-wide
    LaunchAgents directories.
    """

    check_id = "persistence.launch_agents"
    name = "Launch Agents"
    description = "Scans LaunchAgents directories for non-Apple and suspicious agents"
    section = "persistence"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the launch agents check.

        Returns:
            CheckResult with findings for each non-Apple agent found,
            flagging suspicious program paths.
        """
        findings: list[Finding] = []
        agent_dirs = [
            Path.home() / "Library" / "LaunchAgents",
            Path("/Library/LaunchAgents"),
        ]

        non_apple_agents: list[dict] = []

        for agent_dir in agent_dirs:
            if not agent_dir.is_dir():
                continue
            for plist_path in sorted(agent_dir.glob("*.plist")):
                self._analyze_agent(
                    plist_path, non_apple_agents, findings,
                )

        if not non_apple_agents and not findings:
            findings.append(Finding(
                check_id=self.check_id,
                title="No non-Apple launch agents found",
                status=Status.PASS,
                severity=Severity.INFO,
                description="Only Apple launch agents are present.",
            ))
        else:
            agent_names = [a["label"] for a in non_apple_agents]
            findings.append(Finding(
                check_id=self.check_id,
                title=f"{len(non_apple_agents)} non-Apple launch agent(s) found",
                status=Status.WARNING,
                severity=Severity.LOW,
                description=(
                    "Non-Apple launch agents were detected. Review them "
                    "to ensure they are from trusted sources."
                ),
                details={
                    "agent_count": len(non_apple_agents),
                    "agents": non_apple_agents,
                    "agent_names": agent_names,
                },
                recommendation=(
                    "Review each non-Apple launch agent and remove any "
                    "that are unrecognized or no longer needed."
                ),
            ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _analyze_agent(
        self,
        plist_path: Path,
        non_apple_agents: list[dict],
        findings: list[Finding],
    ) -> None:
        """Analyze a single launch agent plist file.

        Args:
            plist_path: Path to the .plist file.
            non_apple_agents: Accumulator list for non-Apple agent details.
            findings: Accumulator list for suspicious findings.
        """
        plist_data = read_plist(plist_path)
        label = plist_data.get("Label", plist_path.stem)

        if any(label.startswith(prefix) for prefix in _APPLE_PREFIXES):
            return

        program_args = plist_data.get(
            "ProgramArguments", [plist_data.get("Program", "")]
        )
        executable = program_args[0] if program_args else ""

        agent_info = {
            "label": label,
            "path": str(plist_path),
            "executable": executable,
        }
        non_apple_agents.append(agent_info)

        if self._is_suspicious_path(executable):
            findings.append(Finding(
                check_id=self.check_id,
                title=f"Suspicious launch agent: {label}",
                status=Status.FAIL,
                severity=Severity.HIGH,
                description=(
                    f"Launch agent '{label}' references a suspicious "
                    f"executable path: {executable}"
                ),
                details=agent_info,
                recommendation=(
                    f"Investigate the agent at {plist_path} and remove "
                    f"it if unrecognized."
                ),
            ))

    def _is_suspicious_path(self, path: str) -> bool:
        """Determine whether an executable path looks suspicious.

        Args:
            path: The executable path string to evaluate.

        Returns:
            True if the path contains known suspicious fragments.
        """
        if not path:
            return False
        return any(fragment in path for fragment in _SUSPICIOUS_PATH_FRAGMENTS)
