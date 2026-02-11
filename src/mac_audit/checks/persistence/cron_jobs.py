"""Cron jobs persistence check.

Inspects both the current user's crontab and the system-wide
/etc/crontab for scheduled tasks. Cron jobs are unusual on
modern macOS and their presence may indicate legacy
configurations or unauthorized persistence.
"""

from pathlib import Path

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command


class CronJobsCheck(BaseCheck):
    """Check for active cron jobs.

    Modern macOS uses launchd for scheduled tasks. The presence of
    cron jobs is uncommon and may warrant investigation, especially
    if the entries are unrecognized.
    """

    check_id = "persistence.cron_jobs"
    name = "Cron Jobs"
    description = "Checks for user and system cron jobs"
    section = "persistence"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the cron jobs check.

        Returns:
            CheckResult with WARNING if cron jobs exist, PASS if none
            are found.
        """
        findings: list[Finding] = []

        self._check_user_crontab(findings)
        self._check_system_crontab(findings)

        if not findings:
            findings.append(Finding(
                check_id=self.check_id,
                title="No cron jobs found",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    "No user or system cron jobs are configured, which "
                    "is normal for modern macOS."
                ),
            ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _check_user_crontab(self, findings: list[Finding]) -> None:
        """Check the current user's crontab for entries.

        Args:
            findings: Accumulator list to append findings to.
        """
        result = run_command(["crontab", "-l"])

        if not result.success:
            # Exit code 1 with "no crontab" is normal
            if "no crontab" in result.stderr.lower():
                return
            return

        lines = [
            line for line in result.stdout.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]

        if not lines:
            return

        findings.append(Finding(
            check_id=self.check_id,
            title=f"{len(lines)} user cron job(s) found",
            status=Status.WARNING,
            severity=Severity.MEDIUM,
            description=(
                "User cron jobs are unusual on modern macOS. Review "
                "the entries to ensure they are legitimate."
            ),
            details={
                "source": "user_crontab",
                "job_count": len(lines),
                "jobs": lines,
            },
            recommendation=(
                "Review each cron entry. Use 'crontab -e' to edit "
                "or 'crontab -r' to remove all user cron jobs."
            ),
        ))

    def _check_system_crontab(self, findings: list[Finding]) -> None:
        """Check /etc/crontab for system-wide cron entries.

        Args:
            findings: Accumulator list to append findings to.
        """
        etc_crontab = Path("/etc/crontab")

        if not etc_crontab.exists():
            return

        try:
            content = etc_crontab.read_text()
        except OSError:
            return

        lines = [
            line for line in content.splitlines()
            if line.strip() and not line.strip().startswith("#")
        ]

        if not lines:
            return

        findings.append(Finding(
            check_id=self.check_id,
            title=f"{len(lines)} system cron entry/entries found in /etc/crontab",
            status=Status.WARNING,
            severity=Severity.MEDIUM,
            description=(
                "System-wide cron entries exist in /etc/crontab. "
                "These run with elevated privileges and should be "
                "reviewed carefully."
            ),
            details={
                "source": "/etc/crontab",
                "entry_count": len(lines),
                "entries": lines,
            },
            recommendation=(
                "Review /etc/crontab entries and remove any that "
                "are unrecognized or unnecessary."
            ),
        ))
