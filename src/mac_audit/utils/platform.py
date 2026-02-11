"""macOS platform detection utilities.

Provides functions to detect the macOS version, architecture,
and hostname of the current system. Used throughout the application
for system metadata and compatibility checks.
"""

import platform
import socket

from mac_audit.utils.command import run_command


def get_macos_version() -> str:
    """Return the macOS version string.

    Returns:
        A version string like '15.3.1', or 'Unknown' if detection fails.
    """
    result = run_command(["sw_vers", "-productVersion"])
    if result.success:
        return result.stdout
    return platform.mac_ver()[0] or "Unknown"


def get_hostname() -> str:
    """Return the machine hostname.

    Returns:
        The system hostname, or 'Unknown' if detection fails.
    """
    try:
        return socket.gethostname()
    except OSError:
        return "Unknown"


def get_architecture() -> str:
    """Return the CPU architecture.

    Returns:
        Architecture string like 'arm64' or 'x86_64'.
    """
    return platform.machine() or "Unknown"


def is_apple_silicon() -> bool:
    """Check whether the system runs on Apple Silicon.

    Returns:
        True if the architecture is arm64 (Apple Silicon).
    """
    return get_architecture() == "arm64"
