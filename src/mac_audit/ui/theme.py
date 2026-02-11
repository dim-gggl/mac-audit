"""Theme and color scheme constants for the mac-audit UI.

Defines all colors, styles, and rich theme configuration used
throughout the application. Ensures a consistent, professional
cybersecurity-terminal appearance across all output.
"""

import rich_click as click

from rich.theme import Theme

# Primary color palette
COLORS: dict[str, str] = {
    "primary": "#00d4aa",
    "secondary": "#7b68ee",
    "accent": "#ff6b6b",
    "success": "#00e676",
    "warning": "#ffd740",
    "danger": "#ff5252",
    "info": "#40c4ff",
    "muted": "#546e7a",
    "text": "#eceff1",
    "text_dim": "#78909c",
    "header": "bold #00d4aa",
    "score_excellent": "#00e676",
    "score_good": "#69f0ae",
    "score_moderate": "#ffd740",
    "score_poor": "#ff9100",
    "score_critical": "#ff5252",
}

# Severity level to color mapping
SEVERITY_COLORS: dict[str, str] = {
    "critical": "bold #ff5252",
    "high": "#ff6b6b",
    "medium": "#ffd740",
    "low": "#40c4ff",
    "info": "#546e7a",
}

# Check status to color mapping
STATUS_COLORS: dict[str, str] = {
    "pass": "#00e676",
    "fail": "#ff5252",
    "warning": "#ffd740",
    "error": "#ff6b6b",
    "skipped": "#546e7a",
}

# Unicode status icons with color markup
STATUS_ICONS: dict[str, str] = {
    "pass": "[#00e676]\u2714[/#00e676]",
    "fail": "[#ff5252]\u2718[/#ff5252]",
    "warning": "[#ffd740]\u26a0[/#ffd740]",
    "error": "[#ff6b6b]\u25cf[/#ff6b6b]",
    "skipped": "[#546e7a]\u25cb[/#546e7a]",
}

# Rich theme instance f
AUDIT_THEME = Theme({
    "primary": COLORS["primary"],
    "secondary": COLORS["secondary"],
    "accent": COLORS["accent"],
    "success": COLORS["success"],
    "warning": COLORS["warning"],
    "danger": COLORS["danger"],
    "info": COLORS["info"],
    "muted": COLORS["muted"],
    "header": COLORS["header"],
})


def configure_rich_click() -> None:
    """Apply the mac-audit theme to rich-click CLI rendering.

    Configures rich-click's global styling to match the application
    color scheme for help text and command group display.
    """
    click.rich_click.STYLE_HELPTEXT = "bold"
    click.rich_click.STYLE_OPTION = COLORS["primary"]
    click.rich_click.STYLE_ARGUMENT = COLORS["secondary"]
    click.rich_click.STYLE_COMMAND = COLORS["primary"]
    click.rich_click.STYLE_SWITCH = COLORS["info"]
    click.rich_click.STYLE_METAVAR = COLORS["text_dim"]
    click.rich_click.STYLE_USAGE = "bold " + COLORS["primary"]
    click.rich_click.STYLE_ERRORS_SUGGESTION = COLORS["warning"]
    click.rich_click.USE_RICH_MARKUP = True
    click.rich_click.USE_MARKDOWN = False
    click.rich_click.SHOW_ARGUMENTS = True


def score_color(score: float) -> str:
    """Return the appropriate color for a numerical score.

    Args:
        score: Security score between 0 and 100.

    Returns:
        A color hex string matching the score's quality band.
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
