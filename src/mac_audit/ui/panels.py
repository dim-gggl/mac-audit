"""Reusable rich panel and table components.

Provides styled, pre-configured UI components for consistent
display of audit information across the terminal interface.
"""

from rich.panel import Panel
from rich.table import Table

from mac_audit.ui.theme import COLORS, SEVERITY_COLORS, STATUS_ICONS


def section_panel(title: str, content: str, score: float = -1) -> Panel:
    """Create a styled panel for a scan section.

    Args:
        title: Panel title (section name).
        content: Renderable content to display inside the panel.
        score: Optional section score (0-100). Negative values hide the score.

    Returns:
        A rich Panel with consistent styling.
    """
    score_suffix = ""
    if score >= 0:
        score_suffix = f"  [{_score_style(score)}]{score:.0f}/100[/]"

    return Panel(
        content,
        title=f"[header]{title}[/header]{score_suffix}",
        border_style=COLORS["primary"],
        padding=(1, 2),
    )


def findings_table() -> Table:
    """Create a pre-configured table for displaying findings.

    Returns:
        A rich Table with columns for status icon, check name,
        severity, and description.
    """
    table = Table(
        show_header=True,
        header_style=COLORS["header"],
        border_style=COLORS["muted"],
        pad_edge=True,
        expand=True,
    )
    table.add_column("", width=3, justify="center")
    table.add_column("Check", style=COLORS["text"], min_width=20)
    table.add_column("Severity", justify="center", min_width=10)
    table.add_column("Description", style=COLORS["text_dim"])
    return table


def add_finding_row(
    table: Table,
    status: str,
    check_name: str,
    severity: str,
    description: str,
) -> None:
    """Add a finding row to a findings table.

    Args:
        table: The findings table to add to.
        status: Status string (pass/fail/warning/error/skipped).
        check_name: Human-readable check name.
        severity: Severity string (critical/high/medium/low/info).
        description: Brief description of the finding.
    """
    icon = STATUS_ICONS.get(status, STATUS_ICONS["error"])
    severity_style = SEVERITY_COLORS.get(severity, COLORS["muted"])
    table.add_row(
        icon,
        check_name,
        f"[{severity_style}]{severity.upper()}[/]",
        description,
    )


def menu_panel(title: str, options: list[tuple[str, str]]) -> Panel:
    """Create a styled menu panel with numbered options.

    Args:
        title: Menu panel title.
        options: List of (key, description) tuples for menu items.

    Returns:
        A rich Panel containing the formatted menu options.
    """
    lines: list[str] = []
    for key, desc in options:
        lines.append(
            f"  [{COLORS['primary']}]{key}[/] {desc}"
        )
    content = "\n".join(lines)
    return Panel(
        content,
        title=f"[header]{title}[/header]",
        border_style=COLORS["secondary"],
        padding=(1, 2),
    )


def _score_style(score: float) -> str:
    """Return a rich style string for a given score value.

    Args:
        score: Score between 0 and 100.

    Returns:
        Rich color markup string.
    """
    if score >= 95:
        return COLORS["score_excellent"]
    if score >= 85:
        return COLORS["score_good"]
    if score >= 55:
        return COLORS["score_moderate"]
    if score >= 40:
        return COLORS["score_poor"]
    return COLORS["score_critical"]
