"""Keychain security configuration check.

Verifies that the macOS Keychain is properly configured with
lock timeouts and lock-on-sleep settings to protect stored
credentials when the system is unattended.
"""

import re
from pathlib import Path

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command


class KeychainStatusCheck(BaseCheck):
    """Check macOS Keychain lock and timeout configuration.

    The Keychain stores passwords, certificates, and encryption
    keys. Proper lock timeout and lock-on-sleep settings ensure
    that stored secrets are protected when the system is idle or
    in sleep mode.
    """

    check_id = "privacy.keychain_status"
    name = "Keychain Status"
    description = "Checks Keychain lock timeout and lock-on-sleep configuration"
    section = "privacy"
    requires_sudo = False

    # Maximum acceptable lock timeout in seconds (6 hours)
    _MAX_TIMEOUT_SECONDS = 21600

    def run(self) -> CheckResult:
        """Execute the Keychain status check.

        Queries the system for keychain list and configuration,
        then inspects timeout and lock-on-sleep settings.

        Returns:
            CheckResult with findings about Keychain security
            configuration.
        """
        findings: list[Finding] = []

        self._check_keychain_list(findings)
        self._check_keychain_settings(findings)

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _check_keychain_list(self, findings: list[Finding]) -> None:
        """List configured keychains and verify the default is present.

        Args:
            findings: List to append any discovered findings to.
        """
        result = run_command(["security", "list-keychains"])

        if not result.success:
            findings.append(Finding(
                check_id=self.check_id,
                title="Could not list keychains",
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description=(
                    f"Failed to list keychains: {result.stderr}"
                ),
                details={"stderr": result.stderr},
            ))
            return

        keychains = [
            line.strip().strip('"')
            for line in result.stdout.splitlines()
            if line.strip()
        ]

        has_login_keychain = any(
            "login.keychain" in kc for kc in keychains
        )

        if has_login_keychain:
            findings.append(Finding(
                check_id=self.check_id,
                title="Login keychain is configured",
                status=Status.PASS,
                severity=Severity.INFO,
                description="The login keychain is present in the keychain search list.",
                details={"keychains": keychains},
            ))
        else:
            findings.append(Finding(
                check_id=self.check_id,
                title="Login keychain not found in search list",
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description=(
                    "The login keychain was not found in the keychain "
                    "search list. Credential storage may not be working "
                    "as expected."
                ),
                details={"keychains": keychains},
                recommendation="Verify keychain configuration in Keychain Access.",
            ))

    def _check_keychain_settings(self, findings: list[Finding]) -> None:
        """Check the default keychain lock timeout and lock-on-sleep.

        Uses `security show-keychain-info` on the login keychain
        to determine timeout duration and sleep-lock behavior.

        Args:
            findings: List to append any discovered findings to.
        """
        result = run_command([
            "security", "show-keychain-info",
            str(self._get_login_keychain_path()),
        ])

        # show-keychain-info outputs to stderr
        output = result.stderr if result.stderr else result.stdout

        if not output:
            findings.append(Finding(
                check_id=self.check_id,
                title="Could not read keychain settings",
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description="Failed to read keychain lock settings.",
                details={"return_code": result.return_code},
            ))
            return

        timeout_seconds = self._parse_timeout(output)
        lock_on_sleep = "lock-on-sleep" in output.lower()

        self._evaluate_timeout(timeout_seconds, findings)
        self._evaluate_lock_on_sleep(lock_on_sleep, findings)

    def _get_login_keychain_path(self) -> str:
        """Determine the path to the login keychain.

        Returns:
            Path string to the login keychain file.
        """
        result = run_command(["security", "default-keychain"])

        if result.success:
            path = result.stdout.strip().strip('"')
            if path:
                return path

        # Fallback to the conventional path
        return str(Path.home() / "Library" / "Keychains" / "login.keychain-db")

    def _parse_timeout(self, output: str) -> int | None:
        """Parse the lock timeout value from keychain info output.

        Args:
            output: Raw output from `security show-keychain-info`.

        Returns:
            Timeout in seconds, or None if parsing fails.
        """
        match = re.search(r"timeout=(\d+)s", output)
        if match:
            return int(match.group(1))

        # Try alternate format
        match = re.search(r"(\d+)\s*seconds?\s*timeout", output, re.IGNORECASE)
        if match:
            return int(match.group(1))

        return None

    def _evaluate_timeout(
        self,
        timeout_seconds: int | None,
        findings: list[Finding],
    ) -> None:
        """Evaluate the keychain lock timeout and produce a finding.

        Args:
            timeout_seconds: Parsed timeout value, or None if unknown.
            findings: List to append any discovered findings to.
        """
        if not timeout_seconds:
            findings.append(Finding(
                check_id=self.check_id,
                title="Keychain has no lock timeout configured",
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description=(
                    "The default keychain does not appear to have a lock "
                    "timeout configured. The keychain may remain unlocked "
                    "indefinitely while the system is running."
                ),
                recommendation=(
                    "Set a keychain lock timeout using Keychain Access "
                    "preferences or the security command."
                ),
                remediation_command=(
                    "security set-keychain-settings -t 3600 -l "
                    "~/Library/Keychains/login.keychain-db"
                ),
            ))
            return

        if timeout_seconds <= self._MAX_TIMEOUT_SECONDS:
            findings.append(Finding(
                check_id=self.check_id,
                title=f"Keychain lock timeout is set ({timeout_seconds}s)",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    f"The keychain will automatically lock after "
                    f"{timeout_seconds} seconds of inactivity."
                ),
                details={"timeout_seconds": timeout_seconds},
            ))
        else:
            findings.append(Finding(
                check_id=self.check_id,
                title=f"Keychain lock timeout is very long ({timeout_seconds}s)",
                status=Status.WARNING,
                severity=Severity.LOW,
                description=(
                    f"The keychain lock timeout is set to {timeout_seconds} "
                    f"seconds, which is longer than the recommended maximum "
                    f"of {self._MAX_TIMEOUT_SECONDS} seconds."
                ),
                details={
                    "timeout_seconds": timeout_seconds,
                    "max_recommended": self._MAX_TIMEOUT_SECONDS,
                },
                recommendation=(
                    "Reduce the keychain lock timeout to 3600 seconds "
                    "(1 hour) or less."
                ),
                remediation_command=(
                    "security set-keychain-settings -t 3600 -l "
                    "~/Library/Keychains/login.keychain-db"
                ),
            ))

    def _evaluate_lock_on_sleep(
        self,
        lock_on_sleep: bool,
        findings: list[Finding],
    ) -> None:
        """Evaluate the lock-on-sleep setting and produce a finding.

        Args:
            lock_on_sleep: Whether lock-on-sleep is enabled.
            findings: List to append any discovered findings to.
        """
        if lock_on_sleep:
            findings.append(Finding(
                check_id=self.check_id,
                title="Keychain locks on sleep",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    "The keychain is configured to lock when the system "
                    "goes to sleep, protecting stored credentials."
                ),
                details={"lock_on_sleep": True},
            ))
        else:
            findings.append(Finding(
                check_id=self.check_id,
                title="Keychain does not lock on sleep",
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description=(
                    "The keychain does not lock when the system sleeps. "
                    "Stored credentials remain accessible after waking "
                    "from sleep without re-authentication."
                ),
                details={"lock_on_sleep": False},
                recommendation=(
                    "Enable lock-on-sleep for the keychain using "
                    "Keychain Access preferences."
                ),
                remediation_command=(
                    "security set-keychain-settings -l "
                    "~/Library/Keychains/login.keychain-db"
                ),
            ))
