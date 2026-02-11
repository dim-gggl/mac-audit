"""Rich terminal report renderer.

Formats and displays audit results directly in the terminal using
rich panels, tables, and colored output. Includes the score dashboard,
per-section breakdowns, and remediation recommendations.
"""

from rich.columns import Columns
from rich.console import Console
from rich.panel import Panel
from rich.table import Table
from rich.text import Text

from mac_audit.core.models import AuditReport, Finding, SectionResult, Status
from mac_audit.core.scoring import score_to_grade
from mac_audit.ui.logo import print_logo
from mac_audit.ui.panels import add_finding_row, findings_table, section_panel
from mac_audit.ui.theme import COLORS, SEVERITY_COLORS, STATUS_ICONS, score_color


class TerminalRenderer:
    """Renders a complete audit report to the terminal.

    Produces a structured, color-coded display including system info,
    score dashboard, per-section findings, and prioritized recommendations.

    Attributes:
        report: The audit report to render.
        console: Themed rich console instance.
    """

    def __init__(self, report: AuditReport, console: Console) -> None:
        """Initialize with the report and console to render to.

        Args:
            report: Completed audit report.
            console: Rich console for output.
        """
        self.report = report
        self.console = console

    def render(self) -> None:
        """Render the complete report to the terminal.

        Displays the logo, system info, score dashboard, section
        details, and recommendations in sequence.
        """
        print_logo(self.console)
        self._render_system_info()
        self._render_score_dashboard()

        for section in self.report.sections:
            self._render_section(section)

        self._render_recommendations()

    def _render_system_info(self) -> None:
        """Display system metadata and scan information."""
        info = Table.grid(padding=(0, 2))
        info.add_row(
            f"[{COLORS['muted']}]Hostname:[/]",
            f"[{COLORS['text']}]{self.report.hostname}[/]",
        )
        info.add_row(
            f"[{COLORS['muted']}]macOS:[/]",
            f"[{COLORS['text']}]{self.report.mac_os_version}[/]",
        )
        info.add_row(
            f"[{COLORS['muted']}]Scan Mode:[/]",
            f"[{COLORS['text']}]{self.report.scan_mode.value.title()}[/]",
        )
        info.add_row(
            f"[{COLORS['muted']}]Duration:[/]",
            f"[{COLORS['text']}]{self.report.duration_ms:.0f}ms[/]",
        )
        info.add_row(
            f"[{COLORS['muted']}]Timestamp:[/]",
            f"[{COLORS['text']}]{self.report.timestamp.strftime('%Y-%m-%d %H:%M:%S UTC')}[/]",
        )
        self.console.print(Panel(
            info,
            title="[header]System Information[/header]",
            border_style=COLORS["muted"],
            padding=(1, 2),
        ))
        self.console.print()

    def _render_score_dashboard(self) -> None:
        """Display the overall score with grade and section breakdown."""
        score = self.report.overall_score
        grade = score_to_grade(score)
        color = score_color(score)

        # Build the large score display
        score_text = Text()
        score_text.append(f"  {score:.0f}", style=f"bold {color}")
        score_text.append("/100  ", style=COLORS["muted"])
        score_text.append(f"Grade: {grade}", style=f"bold {color}")

        # Section score breakdown table
        breakdown = Table.grid(padding=(0, 2))
        for section in self.report.sections:
            sec_color = score_color(section.score)
            bar_length = int(section.score / 5)
            bar = "\u2588" * bar_length + "\u2591" * (20 - bar_length)
            breakdown.add_row(
                f"[{COLORS['text']}]{section.section_name:<25}[/]",
                f"[{sec_color}]{bar}[/]",
                f"[{sec_color}]{section.score:.0f}[/]",
            )

        dashboard = Table.grid()
        dashboard.add_row(score_text)
        dashboard.add_row(Text())
        dashboard.add_row(breakdown)

        self.console.print(Panel(
            dashboard,
            title="[header]Security Score[/header]",
            border_style=COLORS["primary"],
            padding=(1, 2),
        ))
        self.console.print()

    def _render_section(self, section: SectionResult) -> None:
        """Render a single section's results as a panel.

        Args:
            section: The section result to display.
        """
        table = findings_table()

        for check in section.checks:
            if check.error:
                status = "skipped" if "Skipped" in check.error else "error"
                add_finding_row(
                    table, status, check.check_name, "info", check.error
                )
                continue

            for finding in check.findings:
                add_finding_row(
                    table,
                    finding.status.value,
                    finding.title,
                    finding.severity.value,
                    finding.description,
                )

        self.console.print(
            section_panel(section.section_name, table, section.score)
        )
        self.console.print()

    def _render_recommendations(self) -> None:
        """Display prioritized remediation recommendations.

        Collects all FAIL and WARNING findings with recommendations,
        sorts them by severity, and displays them in a prioritized list.
        """
        recommendations: list[tuple[str, Finding]] = []

        for section in self.report.sections:
            for check in section.checks:
                for finding in check.findings:
                    if finding.recommendation and finding.status in (
                        Status.FAIL, Status.WARNING
                    ):
                        recommendations.append((section.section_name, finding))

        if not recommendations:
            self.console.print(
                f"[{COLORS['success']}]No recommendations - looking good![/]"
            )
            return

        # Sort by severity (CRITICAL first)
        severity_order = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}
        recommendations.sort(
            key=lambda x: severity_order.get(x[1].severity.value, 5)
        )

        table = Table(
            show_header=True,
            header_style=COLORS["header"],
            border_style=COLORS["muted"],
            expand=True,
        )
        table.add_column("#", width=4, justify="right")
        table.add_column("Severity", justify="center", min_width=10)
        table.add_column("Section", min_width=12)
        table.add_column("Recommendation")

        for i, (sec_name, finding) in enumerate(recommendations, 1):
            sev_style = SEVERITY_COLORS.get(finding.severity.value, COLORS["muted"])
            table.add_row(
                str(i),
                f"[{sev_style}]{finding.severity.value.upper()}[/]",
                sec_name,
                finding.recommendation,
            )

        self.console.print(Panel(
            table,
            title=f"[header]Recommendations ({len(recommendations)})[/header]",
            border_style=COLORS["warning"],
            padding=(1, 2),
        ))
        self.console.print()
