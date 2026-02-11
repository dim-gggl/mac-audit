"""Packet Filter (PF) rules status check.

Queries the BSD-level packet filter firewall to report the number
of active rules and whether PF is currently enabled. PF provides
low-level network filtering independent of the Application Layer
Firewall.
"""

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command


class PfRulesCheck(BaseCheck):
    """Check the status and rules of the PF packet filter.

    The macOS packet filter (pf) operates at the kernel level and
    provides stateful packet filtering. This check reports whether
    PF is enabled and summarizes the active rule set.
    """

    check_id = "firewall.pf_rules"
    name = "Packet Filter (PF) Rules"
    description = "Lists active PF firewall rules and reports PF status"
    section = "firewall"
    requires_sudo = True

    def run(self) -> CheckResult:
        """Execute the PF rules check.

        Returns:
            CheckResult with an INFO finding summarizing PF status
            and rule count.
        """
        pf_enabled = self._check_pf_enabled()
        rules_result = run_command(["pfctl", "-sr"], sudo=True)

        if not rules_result.success:
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                error=f"Failed to query PF rules: {rules_result.stderr}",
            )

        raw_rules = rules_result.stdout.strip()
        rule_lines = [
            line for line in raw_rules.splitlines() if line.strip()
        ]
        rule_count = len(rule_lines)

        status_label = "enabled" if pf_enabled else "disabled"

        finding = Finding(
            check_id=self.check_id,
            title=f"Packet Filter is {status_label} with {rule_count} rule(s)",
            status=Status.PASS if pf_enabled else Status.WARNING,
            severity=Severity.INFO,
            description=(
                f"PF is currently {status_label}. "
                f"{rule_count} active filtering rule(s) detected."
            ),
            details={
                "pf_enabled": pf_enabled,
                "rule_count": rule_count,
                "rules": raw_rules,
            },
        )

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=[finding],
        )

    def _check_pf_enabled(self) -> bool:
        """Determine whether PF is currently enabled.

        Returns:
            True if PF is enabled, False otherwise.
        """
        result = run_command(["pfctl", "-s", "info"], sudo=True)
        if not result.success:
            return False
        return "enabled" in result.stdout.lower().split("\n")[0]
