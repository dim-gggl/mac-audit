"""Interactive menu system for guided security audits.

Provides a rich terminal interface with menus, prompts, and guided
workflows for users who prefer interactive operation over CLI flags.
"""

from rich.console import Console
from rich.prompt import Prompt

from mac_audit.core.models import AuditConfig, AuditReport, OutputFormat, ScanMode
from mac_audit.core.registry import all_checks, all_scanners
from mac_audit.core.runner import AuditRunner
from mac_audit.core.sudo import SudoManager
from mac_audit.remediation.engine import RemediationEngine
from mac_audit.ui.logo import print_logo
from mac_audit.ui.panels import menu_panel
from mac_audit.ui.prompts import ask_choice, ask_number, confirm_action, get_console
from mac_audit.ui.theme import COLORS


class InteractiveMenu:
    """Main interactive menu for mac-audit.

    Guides the user through scan mode selection, section/check picking,
    output configuration, and result review with remediation options.

    Attributes:
        console: Rich console instance for all output.
    """

    def __init__(self) -> None:
        """Initialize the interactive menu with a themed console."""
        self.console = get_console()

    def run(self) -> None:
        """Launch the interactive menu loop.

        Displays the logo, main menu, and handles navigation through
        scan configuration, execution, and result presentation.
        """
        print_logo(self.console)

        while True:
            self.console.print(menu_panel("Main Menu", [
                ("1", "Full Deep Scan"),
                ("2", "Scan by Section"),
                ("3", "Run Specific Check"),
                ("4", "List All Checks"),
                ("5", "Exit"),
            ]))

            choice = ask_choice(
                "Select an option", ["1", "2", "3", "4", "5"], self.console
            )

            if choice == "1":
                self._run_full_scan()
            elif choice == "2":
                self._run_section_scan()
            elif choice == "3":
                self._run_specific_check()
            elif choice == "4":
                self._list_checks()
            elif choice == "5":
                self.console.print(
                    f"\n[{COLORS['primary']}]Goodbye.[/]\n"
                )
                break

    def _run_full_scan(self) -> None:
        """Configure and execute a full deep scan."""
        fmt = self._ask_format()
        config = AuditConfig(
            scan_mode=ScanMode.FULL,
            output_formats=fmt,
        )
        self._execute_scan(config)

    def _run_section_scan(self) -> None:
        """Let the user pick a section and run its scan."""
        scanners = all_scanners()
        self.console.print(f"\n[header]Available Sections[/header]")
        for i, scanner_cls in enumerate(scanners, 1):
            self.console.print(
                f"  [{COLORS['primary']}]{i}[/] {scanner_cls.section_name} "
                f"[{COLORS['muted']}]({len(scanner_cls.checks)} checks)[/]"
            )

        idx = ask_number(
            "Select section number", 1, len(scanners), self.console
        )
        selected = scanners[idx - 1]

        fmt = self._ask_format()
        config = AuditConfig(
            scan_mode=ScanMode.SECTION,
            target_section=selected.section_id,
            output_formats=fmt,
        )
        self._execute_scan(config)

    def _run_specific_check(self) -> None:
        """Let the user pick a specific check to run."""
        checks = all_checks()
        self.console.print(f"\n[header]Available Checks[/header]")
        current_section = ""
        for i, check_cls in enumerate(checks, 1):
            if check_cls.section != current_section:
                current_section = check_cls.section
                self.console.print(
                    f"\n  [{COLORS['secondary']}]{current_section.upper()}[/]"
                )
            sudo_tag = f" [{COLORS['warning']}](sudo)[/]" if check_cls.requires_sudo else ""
            self.console.print(
                f"    [{COLORS['primary']}]{i:>3}[/] {check_cls.name}{sudo_tag}"
            )

        idx = ask_number(
            "Select check number", 1, len(checks), self.console
        )
        selected = checks[idx - 1]

        fmt = self._ask_format()
        config = AuditConfig(
            scan_mode=ScanMode.CHECK,
            target_check=selected.check_id,
            output_formats=fmt,
        )
        self._execute_scan(config)

    def _list_checks(self) -> None:
        """Display all available checks grouped by section."""
        checks = all_checks()
        current_section = ""
        for check_cls in checks:
            if check_cls.section != current_section:
                current_section = check_cls.section
                self.console.print(f"\n[header]{current_section.upper()}[/header]")
            self.console.print(
                f"  [{COLORS['primary']}]{check_cls.check_id:<35}[/] "
                f"{check_cls.name}"
            )

    def _ask_format(self) -> list[OutputFormat]:
        """Prompt the user for desired output format.

        Returns:
            List of OutputFormat values based on user selection.
        """
        self.console.print(f"\n[header]Output Format[/header]")
        self.console.print(f"  [{COLORS['primary']}]1[/] Terminal only")
        self.console.print(f"  [{COLORS['primary']}]2[/] Terminal + JSON")
        self.console.print(f"  [{COLORS['primary']}]3[/] Terminal + HTML")
        self.console.print(f"  [{COLORS['primary']}]4[/] All formats")

        choice = ask_choice("Select format", ["1", "2", "3", "4"], self.console)

        format_map = {
            "1": [OutputFormat.TERMINAL],
            "2": [OutputFormat.TERMINAL, OutputFormat.JSON],
            "3": [OutputFormat.TERMINAL, OutputFormat.HTML],
            "4": [OutputFormat.ALL],
        }
        return format_map.get(choice, [OutputFormat.TERMINAL])

    def _execute_scan(self, config: AuditConfig) -> None:
        """Execute a scan with the given configuration and show results.

        After the scan completes and reports are generated, offers
        the user the option to apply automated remediations for any
        findings that have remediation commands.

        Args:
            config: Audit configuration to use.
        """
        self.console.print()
        runner = AuditRunner(config)
        report = runner.run()
        generated = runner.generate_reports(report)

        if generated:
            self.console.print()
            for path in generated:
                self.console.print(f"[success]Report saved:[/success] {path}")

        self._offer_remediation(report, runner.sudo_manager)
        self.console.print()

    def _offer_remediation(
        self, report: AuditReport, sudo_manager: SudoManager
    ) -> None:
        """Propose automated remediation for fixable findings.

        Displays all findings that have associated remediation commands,
        then offers the user three choices: apply all, pick individually,
        or skip.

        Args:
            report: The completed audit report to remediate.
            sudo_manager: Sudo manager from the scan session.
        """
        engine = RemediationEngine(report, sudo_manager)
        findings = engine.show_remediable()

        if not findings:
            return

        self.console.print(f"\n[header]Remediation Options[/header]")
        self.console.print(f"  [{COLORS['primary']}]1[/] Apply all remediations")
        self.console.print(f"  [{COLORS['primary']}]2[/] Pick individually")
        self.console.print(f"  [{COLORS['primary']}]3[/] Skip")

        choice = ask_choice("Select option", ["1", "2", "3"], self.console)

        if choice == "1":
            actions = engine.apply_all()
            self._show_remediation_summary(actions)
        elif choice == "2":
            indices_str = Prompt.ask(
                f"[{COLORS['primary']}]Enter numbers to apply (comma-separated)[/]",
                console=self.console,
            )
            try:
                indices = [int(x.strip()) - 1 for x in indices_str.split(",")]
                actions = engine.apply_selected(indices)
                self._show_remediation_summary(actions)
            except ValueError:
                self.console.print(
                    f"[{COLORS['danger']}]Invalid input. Skipping remediation.[/]"
                )

    def _show_remediation_summary(self, actions: list) -> None:
        """Display a summary of remediation actions taken.

        Args:
            actions: List of RemediationAction objects with outcomes.
        """
        if not actions:
            return

        from mac_audit.remediation.actions import ActionStatus

        success = sum(1 for a in actions if a.status == ActionStatus.SUCCESS)
        failed = sum(1 for a in actions if a.status == ActionStatus.FAILED)
        skipped = sum(1 for a in actions if a.status == ActionStatus.SKIPPED)

        self.console.print(
            f"\n[{COLORS['primary']}]Remediation complete:[/] "
            f"[{COLORS['success']}]{success} applied[/], "
            f"[{COLORS['danger']}]{failed} failed[/], "
            f"[{COLORS['muted']}]{skipped} skipped[/]"
        )
