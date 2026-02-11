"""Login items persistence check.

Queries the list of applications configured to launch
automatically at user login via System Events, providing
visibility into auto-starting applications.
"""

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command


class LoginItemsCheck(BaseCheck):
    """Check for applications configured as login items.

    Login items start automatically when a user logs in and can
    include both legitimate productivity tools and potentially
    unwanted software. This check lists all configured login items
    via the System Events scripting interface.
    """

    check_id = "persistence.login_items"
    name = "Login Items"
    description = "Lists applications configured to auto-start at login"
    section = "persistence"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the login items check.

        Returns:
            CheckResult with an INFO finding listing all login items.
        """
        result = run_command([
            "osascript", "-e",
            'tell application "System Events" to get the name '
            "of every login item",
        ])

        if not result.success:
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                error=f"Failed to query login items: {result.stderr}",
            )

        raw_output = result.stdout.strip()
        items = self._parse_login_items(raw_output)

        if not items:
            finding = Finding(
                check_id=self.check_id,
                title="No login items configured",
                status=Status.PASS,
                severity=Severity.INFO,
                description="No applications are set to auto-start at login.",
            )
        else:
            finding = Finding(
                check_id=self.check_id,
                title=f"{len(items)} login item(s) configured",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    "The following applications are configured to start "
                    "automatically at login."
                ),
                details={
                    "item_count": len(items),
                    "items": items,
                },
                recommendation=(
                    "Review login items and remove any that are "
                    "unrecognized or no longer needed."
                ),
            )

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=[finding],
        )

    def _parse_login_items(self, raw_output: str) -> list[str]:
        """Parse the osascript output into a list of login item names.

        Args:
            raw_output: Raw comma-separated output from osascript.

        Returns:
            List of individual login item name strings.
        """
        if not raw_output:
            return []
        return [item.strip() for item in raw_output.split(",") if item.strip()]
