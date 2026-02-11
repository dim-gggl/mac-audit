"""Custom spinner and progress display components.

Provides audit-specific progress indicators including a multi-step
progress display for section scanning and individual check spinners
with live-updating status.
"""

from rich.console import Console
from rich.live import Live
from rich.progress import (
    BarColumn,
    Progress,
    SpinnerColumn,
    TextColumn,
    TimeElapsedColumn,
)
from rich.table import Table
from rich.text import Text

from mac_audit.ui.theme import COLORS, STATUS_ICONS


class AuditProgress:
    """Multi-section progress tracker with rich live display.

    Shows a live-updating table of scan sections and their completion
    status, with an animated spinner for the currently running check.

    Attributes:
        console: Rich console instance.
        total_checks: Total number of checks to execute.
    """

    def __init__(
        self, console: Console, sections: list[str], total_checks: int
    ) -> None:
        """Initialize the progress tracker.

        Args:
            console: Rich console for rendering.
            sections: List of section display names to track.
            total_checks: Total checks across all sections.
        """
        self.console = console
        self.sections = sections
        self.total_checks = total_checks
        self._completed = 0
        self._current_section = ""
        self._current_check = ""
        self._section_status: dict[str, str] = {s: "pending" for s in sections}
        self._progress = Progress(
            SpinnerColumn("dots", style=COLORS["primary"]),
            TextColumn("[bold]{task.description}[/bold]"),
            BarColumn(
                bar_width=30,
                complete_style=COLORS["primary"],
                finished_style=COLORS["success"],
            ),
            TextColumn("[{task.completed}/{task.total}]"),
            TimeElapsedColumn(),
            console=console,
        )
        self._task_id = self._progress.add_task(
            "Scanning...", total=total_checks
        )
        self._live: Live | None = None

    def start(self) -> None:
        """Begin the live progress display."""
        self._live = Live(
            self._build_display(),
            console=self.console,
            refresh_per_second=8,
        )
        self._live.start()

    def update_check(self, section: str, check_name: str) -> None:
        """Update the display to show the currently running check.

        Args:
            section: The section the check belongs to.
            check_name: Human-readable name of the current check.
        """
        self._current_section = section
        self._current_check = check_name
        self._section_status[section] = "running"
        self._progress.update(
            self._task_id,
            description=f"Scanning {section}",
        )
        if self._live:
            self._live.update(self._build_display())

    def complete_check(self, section: str, check_name: str, status: str) -> None:
        """Mark a check as completed in the progress display.

        Args:
            section: The section the check belongs to.
            check_name: Human-readable name of the completed check.
            status: Result status string (pass/fail/warning/etc).
        """
        self._completed += 1
        self._progress.update(self._task_id, completed=self._completed)
        if self._live:
            self._live.update(self._build_display())

    def complete_section(self, section: str) -> None:
        """Mark an entire section as completed.

        Args:
            section: The section name to mark as done.
        """
        self._section_status[section] = "done"
        if self._live:
            self._live.update(self._build_display())

    def finish(self) -> None:
        """Complete the progress display and stop the live renderer."""
        self._progress.update(
            self._task_id,
            completed=self.total_checks,
            description="Scan complete",
        )
        if self._live:
            self._live.update(self._build_display())
            self._live.stop()

    def _build_display(self) -> Table:
        """Build the composite progress display table.

        Returns:
            A rich Table combining section status and progress bar.
        """
        table = Table.grid(padding=(0, 2))
        table.add_row(self._progress)

        if self._current_check:
            status_line = Text()
            status_line.append("  Current: ", style=COLORS["muted"])
            status_line.append(
                f"{self._current_section} > {self._current_check}",
                style=COLORS["text"],
            )
            table.add_row(status_line)

        return table
