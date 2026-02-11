"""Styled prompts and confirmation dialogs.

Provides themed user input functions for the interactive menu
and remediation confirmation flows.
"""

from rich.console import Console
from rich.prompt import Confirm, IntPrompt, Prompt

from mac_audit.ui.theme import AUDIT_THEME, COLORS


def get_console() -> Console:
    """Return a themed console instance.

    Returns:
        A rich Console configured with the mac-audit theme.
    """
    return Console(theme=AUDIT_THEME)


def ask_choice(prompt_text: str, choices: list[str], console: Console) -> str:
    """Prompt the user to select from a list of valid choices.

    Args:
        prompt_text: The question to display.
        choices: Valid string options the user can enter.
        console: Rich console for output.

    Returns:
        The user's selected choice string.
    """
    return Prompt.ask(
        f"[{COLORS['primary']}]{prompt_text}[/]",
        choices=choices,
        console=console,
    )


def ask_number(
    prompt_text: str, minimum: int, maximum: int, console: Console
) -> int:
    """Prompt the user to enter a number within a range.

    Args:
        prompt_text: The question to display.
        minimum: Minimum acceptable value (inclusive).
        maximum: Maximum acceptable value (inclusive).
        console: Rich console for output.

    Returns:
        The user's selected integer.
    """
    while True:
        value = IntPrompt.ask(
            f"[{COLORS['primary']}]{prompt_text}[/]",
            console=console,
        )
        if minimum <= value <= maximum:
            return value
        console.print(
            f"[warning]Please enter a number between {minimum} and {maximum}.[/warning]"
        )


def confirm_action(prompt_text: str, console: Console, default: bool = False) -> bool:
    """Ask the user for a yes/no confirmation.

    Args:
        prompt_text: The question to display.
        console: Rich console for output.
        default: Default value if the user presses Enter.

    Returns:
        True if the user confirmed, False otherwise.
    """
    return Confirm.ask(
        f"[{COLORS['primary']}]{prompt_text}[/]",
        default=default,
        console=console,
    )
