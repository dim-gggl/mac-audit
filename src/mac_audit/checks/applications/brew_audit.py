"""Homebrew package audit check.

Verifies the health of Homebrew installations by checking for
outdated packages and configuration issues that may introduce
security vulnerabilities.
"""

import json

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command


class BrewAuditCheck(BaseCheck):
    """Check Homebrew package health and outdated formulae.

    Outdated packages may contain known vulnerabilities that have
    been patched in newer versions. This check identifies packages
    needing updates and any Homebrew configuration issues.
    """

    check_id = "applications.brew_audit"
    name = "Homebrew Audit"
    description = "Checks for outdated Homebrew packages and issues"
    section = "applications"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the Homebrew audit check.

        First verifies Homebrew is installed, then checks for
        outdated packages and runs brew doctor.

        Returns:
            CheckResult with findings about Homebrew health.
        """
        # Check if Homebrew is installed
        brew_check = run_command(["which", "brew"])
        if not brew_check.success:
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                findings=[Finding(
                    check_id=self.check_id,
                    title="Homebrew not installed",
                    status=Status.SKIPPED,
                    severity=Severity.INFO,
                    description="Homebrew is not installed on this system.",
                )],
            )

        findings: list[Finding] = []
        self._check_outdated(findings)
        self._check_doctor(findings)

        if not findings:
            findings.append(Finding(
                check_id=self.check_id,
                title="Homebrew is healthy",
                status=Status.PASS,
                severity=Severity.INFO,
                description="All packages are up to date and no issues found.",
            ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _check_outdated(self, findings: list[Finding]) -> None:
        """Check for outdated Homebrew packages.

        Args:
            findings: List to append outdated package findings to.
        """
        result = run_command(["brew", "outdated", "--json"], timeout=60)
        if not result.success:
            return

        try:
            data = json.loads(result.stdout)
        except (json.JSONDecodeError, ValueError):
            return

        # Handle both old and new brew JSON formats
        formulae = data.get("formulae", data) if isinstance(data, dict) else data
        if not isinstance(formulae, list):
            formulae = []

        casks = data.get("casks", []) if isinstance(data, dict) else []

        total_outdated = len(formulae) + len(casks)
        if total_outdated:
            package_names = [
                p.get("name", p.get("_name", "unknown"))
                if isinstance(p, dict) else str(p)
                for p in formulae[:15]
            ]

            findings.append(Finding(
                check_id=self.check_id,
                title=f"{total_outdated} outdated Homebrew package(s)",
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description=(
                    f"Found {total_outdated} outdated packages that may "
                    f"contain known vulnerabilities."
                ),
                details={
                    "outdated_formulae": len(formulae),
                    "outdated_casks": len(casks),
                    "sample_packages": package_names,
                },
                recommendation="Run 'brew upgrade' to update all packages.",
                remediation_command="brew upgrade",
            ))

    def _check_doctor(self, findings: list[Finding]) -> None:
        """Run brew doctor to detect configuration issues.

        Args:
            findings: List to append doctor findings to.
        """
        result = run_command(["brew", "doctor"], timeout=60)

        if not result.success and result.stdout:
            # brew doctor exits non-zero when warnings exist
            warning_count = result.stdout.count("Warning:")
            if warning_count:
                findings.append(Finding(
                    check_id=self.check_id,
                    title=f"Homebrew doctor found {warning_count} warning(s)",
                    status=Status.WARNING,
                    severity=Severity.LOW,
                    description=(
                        f"Brew doctor reported {warning_count} configuration "
                        f"warnings that should be reviewed."
                    ),
                    details={"warnings": result.stdout[:500]},
                    recommendation="Run 'brew doctor' and follow its suggestions.",
                ))
