"""Sudo elevation manager.

Handles graceful sudo privilege escalation. Checks whether sudo
is needed for any pending checks, prompts the user only when
required, and caches the authorization state for the session.
"""

import subprocess

from rich.console import Console
from rich.prompt import Confirm

from mac_audit.ui.theme import AUDIT_THEME


class SudoManager:
    """Manages sudo privilege escalation for checks that require it.

    Follows a lazy escalation strategy: never requests sudo upfront
    unless pre-authorized via CLI flag. When a check needs sudo,
    explains why and asks the user for confirmation exactly once.

    Attributes:
        authorized: Whether sudo has been successfully obtained.
        declined: Whether the user explicitly declined sudo.
    """

    def __init__(
        self, pre_authorized: bool = False, pre_declined: bool = False
    ) -> None:
        """Initialize the sudo manager.

        Args:
            pre_authorized: Whether sudo was granted via --sudo CLI flag.
            pre_declined: Whether sudo was explicitly declined via --no-sudo.
        """
        self.authorized: bool = pre_authorized
        self.declined: bool = pre_declined
        self._console = Console(theme=AUDIT_THEME)

    def ensure_sudo(self, reason: str = "") -> bool:
        """Request sudo elevation if not already authorized.

        Displays a user-friendly explanation of why sudo is needed
        and prompts for confirmation. If the user has already declined
        in this session, returns False immediately without re-prompting.

        Args:
            reason: Human-readable explanation of why sudo is needed.

        Returns:
            True if sudo is available, False otherwise.
        """
        if self.authorized:
            return True

        if self.declined:
            return False

        # Check if sudo credentials are already cached
        if self._validate_sudo():
            self.authorized = True
            return True

        if reason:
            self._console.print(
                f"\n[warning]Elevated privileges needed:[/warning] {reason}"
            )

        granted = Confirm.ask(
            "[primary]Grant sudo access for this session?[/primary]",
            default=False,
            console=self._console,
        )

        if granted:
            self.authorized = self._request_sudo()
            if not self.authorized:
                self._console.print("[danger]Failed to obtain sudo.[/danger]")
            return self.authorized

        self.declined = True
        self._console.print(
            "[muted]Sudo declined. Some checks will be skipped.[/muted]"
        )
        return False

    def _validate_sudo(self) -> bool:
        """Test whether sudo credentials are cached and valid.

        Uses non-interactive sudo validation to check if a previous
        sudo session is still active.

        Returns:
            True if sudo is available without prompting.
        """
        try:
            result = subprocess.run(
                ["sudo", "-nv"],
                capture_output=True,
                timeout=5,
            )
            return result.returncode == 0
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False

    def _request_sudo(self) -> bool:
        """Trigger a sudo prompt to cache credentials.

        Runs a harmless sudo command to force credential caching
        so subsequent sudo calls succeed without prompting.

        Returns:
            True if sudo authentication succeeded.
        """
        try:
            result = subprocess.run(
                ["sudo", "-v"],
                timeout=60,
            )
            return result.returncode == 0
        except (subprocess.TimeoutExpired, FileNotFoundError):
            return False
