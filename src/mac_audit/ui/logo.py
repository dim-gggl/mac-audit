"""ASCII art logo for mac-audit.

Displays the application banner with version information using
the cybersecurity terminal color scheme with gradient effect.
"""

from rich.console import Console
from rich.text import Text

from mac_audit import __version__
from mac_audit.ui.theme import COLORS

LOGO = r"""
  ___  ___  ________  ________          ________  ___  ___  ________  ___  _________
 |\  \|\  \|\   __  \|\   ____\        |\   __  \|\  \|\  \|\   ___ \|\  \|\___   ___\
 \ \  \\\  \ \  \|\  \ \  \___|        \ \  \|\  \ \  \\\  \ \  \_|\ \ \  \|___ \  \_|
  \ \   __  \ \   __  \ \  \            \ \   __  \ \  \\\  \ \  \ \\ \ \  \   \ \  \
   \ \  \ \  \ \  \ \  \ \  \____        \ \  \ \  \ \  \\\  \ \  \_\\ \ \  \   \ \  \
    \ \__\ \__\ \__\ \__\ \_______\       \ \__\ \__\ \_______\ \_______\ \__\   \ \__\
     \|__|\|__|\|__|\|__|\|_______|        \|__|\|__|\|_______|\|_______|\|__|    \|__|
"""

TAGLINE = "macOS Security Audit Tool"

# Gradient colors from left to right for the logo lines
_GRADIENT = [
    "#00d4aa",
    "#1cb8c4",
    "#389cde",
    "#5580f8",
    "#7b68ee",
    "#7b68ee",
    "#5580f8",
]


def print_logo(console: Console) -> None:
    """Render the ASCII logo with gradient coloring and version tag.

    Applies a vertical gradient across the logo lines using the
    primary-to-secondary color transition, followed by the tagline
    and version number.

    Args:
        console: Rich console instance to print to.
    """
    lines = LOGO.strip("\n").split("\n")
    text = Text()

    for i, line in enumerate(lines):
        color = _GRADIENT[i % len(_GRADIENT)]
        text.append(line + "\n", style=color)

    console.print(text)
    console.print(
        f"  [bold {COLORS['primary']}]{TAGLINE}[/]"
        f"  [dim]v{__version__}[/dim]\n",
        justify="left",
    )
