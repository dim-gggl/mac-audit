"""Integration tests for the interactive menu system.

Verifies that the InteractiveMenu correctly handles user input
and dispatches to the appropriate scan workflows.
"""

from unittest.mock import MagicMock, patch

from mac_audit.interactive import InteractiveMenu
from mac_audit.utils.command import CommandResult


def _mock_run_command(*args, **kwargs):
    """Universal mock returning a safe default for any command."""
    return CommandResult(
        success=True, stdout="", stderr="", return_code=0,
    )


class TestInteractiveMenu:
    """Integration tests for InteractiveMenu navigation."""

    def test_exit_choice_terminates(self, mocker, populated_registry):
        """Choosing exit (5) terminates the menu loop."""
        mocker.patch(
            "mac_audit.interactive.ask_choice",
            return_value="5",
        )
        mocker.patch("mac_audit.interactive.print_logo")

        menu = InteractiveMenu()
        menu.run()

    def test_list_checks_displays_output(self, mocker, populated_registry):
        """Choosing list checks (4) then exit displays checks."""
        mocker.patch(
            "mac_audit.interactive.ask_choice",
            side_effect=["4", "5"],
        )
        mocker.patch("mac_audit.interactive.print_logo")

        menu = InteractiveMenu()
        menu.run()

    def test_full_scan_choice_executes(self, mocker, populated_registry):
        """Choosing full scan (1) triggers a scan and then exits."""
        mocker.patch(
            "mac_audit.interactive.ask_choice",
            side_effect=["1", "1", "3", "5"],
        )
        mocker.patch("mac_audit.interactive.print_logo")
        mocker.patch("mac_audit.interactive.Prompt.ask", return_value="")
        mocker.patch("rich.prompt.Confirm.ask", return_value=False)

        with patch("mac_audit.utils.command.run_command", side_effect=_mock_run_command):
            with patch("mac_audit.checks.applications.app_permissions.os.path.exists", return_value=False):
                menu = InteractiveMenu()
                menu.run()
