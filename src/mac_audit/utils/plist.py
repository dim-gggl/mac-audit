"""Plist reading utilities for macOS configuration files.

Provides safe plist parsing with error handling for reading
macOS preference files and launch agent/daemon definitions.
"""

import plistlib
from pathlib import Path
from typing import Any

from mac_audit.utils.command import run_command


def read_plist(path: str | Path) -> dict[str, Any]:
    """Read and parse a plist file.

    Handles both XML and binary plist formats. Returns an empty
    dictionary if the file cannot be read or parsed.

    Args:
        path: Filesystem path to the plist file.

    Returns:
        Parsed plist contents as a dictionary, or empty dict on failure.
    """
    filepath = Path(path)
    if not filepath.exists():
        return {}

    try:
        with filepath.open("rb") as f:
            return plistlib.load(f)
    except (plistlib.InvalidFileException, OSError, ValueError):
        return {}


def read_defaults(domain: str, key: str = "") -> str:
    """Read a macOS defaults value using the defaults command.

    Uses the `defaults read` command to retrieve preference values.
    This is preferred over direct plist file access for domains
    managed by cfprefsd.

    Args:
        domain: The defaults domain (e.g., 'com.apple.alf').
        key: Specific key to read. If empty, reads the entire domain.

    Returns:
        The string output from defaults, or empty string on failure.
    """
    args = ["defaults", "read", domain]
    if key:
        args.append(key)

    result = run_command(args)
    if result.success:
        return result.stdout
    return ""
