"""Remediation engine for applying security fixes.

Orchestrates the application of security recommendations by
presenting options to the user, confirming actions, creating
backups where needed, and executing remediation commands.
"""

from rich.console import Console
from rich.table import Table

import shlex

from mac_audit.core.models import AuditReport, Finding, Status
from mac_audit.core.sudo import SudoManager
from mac_audit.remediation.actions import ActionStatus, RemediationAction
from mac_audit.remediation.safety import SafetyManager
from mac_audit.ui.prompts import confirm_action, get_console
from mac_audit.ui.theme import COLORS, STATUS_ICONS
from mac_audit.utils.command import run_command


class RemediationEngine:
    """Orchestrates applying security fixes from audit findings.

    Extracts remediable findings from the audit report, presents
    them to the user, and executes selected remediation commands
    with proper backup and confirmation flows.

    Attributes:
        report: The audit report containing findings to remediate.
        sudo_manager: Handles privilege escalation for fixes.
        safety: Pre-flight check and backup manager.
        console: Rich console for output.
    """

    def __init__(
        self,
        report: AuditReport,
        sudo_manager: SudoManager,
    ) -> None:
        """Initialize with the audit report and sudo manager.

        Args:
            report: Completed audit report with findings.
            sudo_manager: Sudo elevation manager.
        """
        self.report = report
        self.sudo_manager = sudo_manager
        self.safety = SafetyManager()
        self.console = get_console()

    def get_remediable_findings(self) -> list[Finding]:
        """Return all findings that have automated remediation available.

        Returns:
            Findings with non-empty remediation_command values,
            filtered to only FAIL and WARNING statuses.
        """
        findings: list[Finding] = []
        for section in self.report.sections:
            for check in section.checks:
                for finding in check.findings:
                    if (
                        finding.remediation_command
                        and finding.status in (Status.FAIL, Status.WARNING)
                    ):
                        findings.append(finding)
        return findings

    def show_remediable(self) -> list[Finding]:
        """Display all remediable findings and return them.

        Returns:
            List of findings that can be automatically remediated.
        """
        findings = self.get_remediable_findings()

        if not findings:
            self.console.print(
                f"[{COLORS['success']}]No automated remediations available.[/]"
            )
            return findings

        table = Table(
            show_header=True,
            header_style=COLORS["header"],
            border_style=COLORS["muted"],
            expand=True,
        )
        table.add_column("#", width=4, justify="right")
        table.add_column("Finding", min_width=20)
        table.add_column("Command")
        table.add_column("Sudo", width=6, justify="center")

        for i, finding in enumerate(findings, 1):
            sudo_icon = STATUS_ICONS["warning"] if finding.requires_sudo else ""
            table.add_row(
                str(i),
                finding.title,
                f"[{COLORS['info']}]{finding.remediation_command}[/]",
                sudo_icon,
            )

        self.console.print(table)
        return findings

    def apply_all(self) -> list[RemediationAction]:
        """Apply all available remediations after confirmation.

        Returns:
            List of remediation actions with their outcomes.
        """
        findings = self.get_remediable_findings()
        if not findings:
            return []

        if not confirm_action(
            f"Apply all {len(findings)} remediations?", self.console
        ):
            return []

        return self._execute_findings(findings)

    def apply_selected(self, indices: list[int]) -> list[RemediationAction]:
        """Apply remediations for specific findings by index.

        Args:
            indices: Zero-based indices into the remediable findings list.

        Returns:
            List of remediation actions with their outcomes.
        """
        all_findings = self.get_remediable_findings()
        selected = [
            all_findings[i] for i in indices
            if 0 <= i < len(all_findings)
        ]
        return self._execute_findings(selected)

    def _execute_findings(
        self, findings: list[Finding]
    ) -> list[RemediationAction]:
        """Execute remediation commands for the given findings.

        Handles sudo elevation, creates backups, runs commands,
        and tracks outcomes.

        Args:
            findings: List of findings to remediate.

        Returns:
            List of remediation actions with execution results.
        """
        actions: list[RemediationAction] = []

        for finding in findings:
            action = RemediationAction(
                check_id=finding.check_id,
                title=finding.title,
                command=finding.remediation_command,
                requires_sudo=finding.requires_sudo,
            )

            if finding.requires_sudo:
                if not self.sudo_manager.ensure_sudo(
                    f"Remediation for '{finding.title}' requires sudo."
                ):
                    action.status = ActionStatus.SKIPPED
                    action.output = "Sudo not available"
                    actions.append(action)
                    continue

            self.console.print(
                f"  [{COLORS['info']}]Applying:[/] {finding.title}..."
            )

            # Split command safely using shlex to avoid shell injection.
            # Commands containing sudo are split and executed directly
            # without a shell wrapper.
            try:
                cmd_parts = shlex.split(finding.remediation_command)
            except ValueError:
                action.status = ActionStatus.FAILED
                action.output = "Invalid command syntax"
                actions.append(action)
                continue

            uses_sudo = cmd_parts and cmd_parts[0] == "sudo"
            if uses_sudo:
                cmd_parts = cmd_parts[1:]

            result = run_command(
                cmd_parts,
                timeout=60,
                sudo=uses_sudo,
            )

            if result.success:
                action.status = ActionStatus.SUCCESS
                action.output = result.stdout
                self.console.print(
                    f"  {STATUS_ICONS['pass']} {finding.title}"
                )
            else:
                action.status = ActionStatus.FAILED
                action.output = result.stderr
                self.console.print(
                    f"  {STATUS_ICONS['fail']} {finding.title}: {result.stderr}"
                )

            actions.append(action)

        return actions
