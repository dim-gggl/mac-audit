"""File permission and ownership verification utilities.

Provides functions to check file permissions, ownership, and
world-readability for security auditing of sensitive files.
"""

import os
import stat
from pathlib import Path


def is_world_readable(path: str | Path) -> bool:
    """Check whether a file is readable by any user.

    Args:
        path: Filesystem path to check.

    Returns:
        True if the file has world-readable permissions.
    """
    filepath = Path(path)
    if not filepath.exists():
        return False

    try:
        mode = filepath.stat().st_mode
        return bool(mode & stat.S_IROTH)
    except OSError:
        return False


def is_world_writable(path: str | Path) -> bool:
    """Check whether a file is writable by any user.

    Args:
        path: Filesystem path to check.

    Returns:
        True if the file has world-writable permissions.
    """
    filepath = Path(path)
    if not filepath.exists():
        return False

    try:
        mode = filepath.stat().st_mode
        return bool(mode & stat.S_IWOTH)
    except OSError:
        return False


def get_permission_string(path: str | Path) -> str:
    """Return the octal permission string for a file.

    Args:
        path: Filesystem path to inspect.

    Returns:
        Octal permission string like '0644', or empty string on failure.
    """
    filepath = Path(path)
    if not filepath.exists():
        return ""

    try:
        mode = filepath.stat().st_mode
        return oct(stat.S_IMODE(mode))
    except OSError:
        return ""


def get_owner(path: str | Path) -> str:
    """Return the owner username of a file.

    Args:
        path: Filesystem path to inspect.

    Returns:
        Owner username string, or empty string on failure.
    """
    filepath = Path(path)
    if not filepath.exists():
        return ""

    try:
        return filepath.owner()
    except (OSError, KeyError):
        return ""


def find_files_with_pattern(
    directory: str | Path,
    patterns: list[str],
    max_depth: int = 3,
) -> list[Path]:
    """Find files matching any of the given glob patterns.

    Searches the given directory up to a maximum depth for files
    matching the specified patterns. Used for locating sensitive
    files like .env, credentials, and key files.

    Args:
        directory: Root directory to search from.
        patterns: List of glob patterns to match (e.g., '*.env', '*.pem').
        max_depth: Maximum directory depth to recurse into.

    Returns:
        List of matching file paths, sorted alphabetically.
    """
    root = Path(directory)
    if not root.is_dir():
        return []

    matches: list[Path] = []
    for pattern in patterns:
        try:
            for match in root.rglob(pattern):
                # Enforce max depth by counting path components
                relative = match.relative_to(root)
                if len(relative.parts) <= max_depth and match.is_file():
                    matches.append(match)
        except (OSError, PermissionError):
            continue

    return sorted(set(matches))
