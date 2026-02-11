"""Screen lock configuration check.

Verifies whether the screen lock is configured with a reasonable
timeout and requires a password, preventing unauthorized physical
access when the user steps away.
"""

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command


class ScreenLockCheck(BaseCheck):
    """Check screen lock timeout and password requirement.

    A properly configured screen lock is essential for physical
    security, ensuring that an unattended machine is not accessible
    to unauthorized users.
    """

    check_id = "system.screen_lock"
    name = "Screen Lock"
    description = "Checks screen lock timeout and password requirement"
    section = "system"
    requires_sudo = False

    # Maximum acceptable idle time before lock (in seconds)
    _MAX_IDLE_TIME = 300

    def run(self) -> CheckResult:
        """Execute the screen lock configuration check.

        Returns:
            CheckResult with findings about password requirement
            and idle timeout configuration.
        """
        findings: list[Finding] = []

        # Check if password is required after sleep/screensaver
        ask_result = run_command([
            "defaults", "read",
            "com.apple.screensaver", "askForPassword",
        ])

        password_required = ask_result.success and ask_result.stdout.strip() == "1"

        if password_required:
            findings.append(Finding(
                check_id=self.check_id,
                title="Password required after screensaver",
                status=Status.PASS,
                severity=Severity.INFO,
                description="A password is required to unlock after screensaver activates.",
            ))
        else:
            findings.append(Finding(
                check_id=self.check_id,
                title="No password required after screensaver",
                status=Status.FAIL,
                severity=Severity.HIGH,
                description=(
                    "The system does not require a password after the "
                    "screensaver activates, allowing physical access."
                ),
                recommendation="Require password immediately after screensaver starts.",
                remediation_command=(
                    "defaults write com.apple.screensaver askForPassword -int 1 && "
                    "defaults write com.apple.screensaver askForPasswordDelay -int 0"
                ),
            ))

        # Check screensaver idle time
        idle_result = run_command([
            "defaults", "-currentHost", "read",
            "com.apple.screensaver", "idleTime",
        ])

        if idle_result.success:
            try:
                idle_seconds = int(idle_result.stdout.strip())
                if idle_seconds <= self._MAX_IDLE_TIME:
                    findings.append(Finding(
                        check_id=self.check_id,
                        title=f"Screen lock activates after {idle_seconds}s",
                        status=Status.PASS,
                        severity=Severity.INFO,
                        description=(
                            f"Screensaver activates after {idle_seconds} seconds "
                            f"of inactivity (threshold: {self._MAX_IDLE_TIME}s)."
                        ),
                        details={"idle_seconds": idle_seconds},
                    ))
                else:
                    findings.append(Finding(
                        check_id=self.check_id,
                        title=f"Screen lock delay too long ({idle_seconds}s)",
                        status=Status.WARNING,
                        severity=Severity.MEDIUM,
                        description=(
                            f"Screensaver activates after {idle_seconds} seconds. "
                            f"Recommended maximum is {self._MAX_IDLE_TIME} seconds."
                        ),
                        details={"idle_seconds": idle_seconds},
                        recommendation=(
                            f"Set screensaver idle time to {self._MAX_IDLE_TIME} "
                            f"seconds or less."
                        ),
                    ))
            except ValueError:
                pass

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )
