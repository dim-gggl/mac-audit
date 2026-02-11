"""Launch daemons persistence check.

Scans the system-wide LaunchDaemons directory for non-Apple
daemon plist files. Launch daemons run as root and persist
across reboots, making them a high-value target for persistent
unauthorized access.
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


class LaunchDaemonsCheck(BaseCheck):
    """Check for non-Apple and suspicious launch daemons.

    Launch daemons run as root at system startup and are a powerful
    persistence mechanism. This check scans /Library/LaunchDaemons/
    for non-Apple entries and flags suspicious program paths.
    """

    check_id = "persistence.launch_daemons"
    name = "Launch Daemons"
    description = "Scans LaunchDaemons directory for non-Apple and suspicious daemons"
    section = "persistence"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the launch daemons check.

        Returns:
            CheckResult with findings for each non-Apple daemon found,
            flagging suspicious program paths.
        """
        findings: list[Finding] = []
        daemons_dir = Path("/Library/LaunchDaemons")

        if not daemons_dir.is_dir():
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                findings=[Finding(
                    check_id=self.check_id,
                    title="LaunchDaemons directory not found",
                    status=Status.PASS,
                    severity=Severity.INFO,
                    description="The /Library/LaunchDaemons/ directory does not exist.",
                )],
            )

        non_apple_daemons: list[dict] = []

        for plist_path in sorted(daemons_dir.glob("*.plist")):
            self._analyze_daemon(plist_path, non_apple_daemons, findings)

        if not non_apple_daemons and not findings:
            findings.append(Finding(
                check_id=self.check_id,
                title="No non-Apple launch daemons found",
                status=Status.PASS,
                severity=Severity.INFO,
                description="Only Apple launch daemons are present.",
            ))
        else:
            daemon_names = [d["label"] for d in non_apple_daemons]
            findings.append(Finding(
                check_id=self.check_id,
                title=f"{len(non_apple_daemons)} non-Apple launch daemon(s) found",
                status=Status.WARNING,
                severity=Severity.LOW,
                description=(
                    "Non-Apple launch daemons were detected. These run as "
                    "root at boot and should be from trusted sources."
                ),
                details={
                    "daemon_count": len(non_apple_daemons),
                    "daemons": non_apple_daemons,
                    "daemon_names": daemon_names,
                },
                recommendation=(
                    "Review each non-Apple launch daemon and remove any "
                    "that are unrecognized or no longer needed."
                ),
            ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _analyze_daemon(
        self,
        plist_path: Path,
        non_apple_daemons: list[dict],
        findings: list[Finding],
    ) -> None:
        """Analyze a single launch daemon plist file.

        Args:
            plist_path: Path to the .plist file.
            non_apple_daemons: Accumulator list for non-Apple daemon details.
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

        daemon_info = {
            "label": label,
            "path": str(plist_path),
            "executable": executable,
        }
        non_apple_daemons.append(daemon_info)

        if self._is_suspicious_path(executable):
            findings.append(Finding(
                check_id=self.check_id,
                title=f"Suspicious launch daemon: {label}",
                status=Status.FAIL,
                severity=Severity.CRITICAL,
                description=(
                    f"Launch daemon '{label}' references a suspicious "
                    f"executable path: {executable}"
                ),
                details=daemon_info,
                recommendation=(
                    f"Investigate the daemon at {plist_path} and remove "
                    f"it if unrecognized. Daemons run as root."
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
