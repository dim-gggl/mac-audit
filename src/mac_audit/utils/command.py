"""Subprocess execution wrapper with structured error handling.

Provides a safe, consistent interface for running macOS system
commands with timeout protection, error capture, and optional
sudo elevation.
"""

import dataclasses
import subprocess


@dataclasses.dataclass
class CommandResult:
    """Result of a subprocess execution.

    Attributes:
        success: Whether the command exited with code 0.
        stdout: Standard output content, stripped of trailing whitespace.
        stderr: Standard error content, stripped of trailing whitespace.
        return_code: Process exit code.
        timed_out: Whether the command exceeded its timeout.
    """

    success: bool
    stdout: str
    stderr: str
    return_code: int
    timed_out: bool = False


def run_command(
    args: list[str],
    timeout: int = 30,
    sudo: bool = False,
) -> CommandResult:
    """Execute a system command safely with timeout and error capture.

    Runs the given command as a subprocess, capturing both stdout and
    stderr. Handles timeouts and unexpected errors gracefully, always
    returning a structured result rather than raising exceptions.

    Args:
        args: Command and arguments as a list of strings.
        timeout: Maximum execution time in seconds before killing
            the process.
        sudo: Whether to prepend sudo to the command.

    Returns:
        Structured result with output, status, and timeout information.
    """
    if sudo:
        args = ["sudo"] + args

    try:
        process = subprocess.run(
            args,
            capture_output=True,
            text=True,
            timeout=timeout,
        )
        return CommandResult(
            success=process.returncode == 0,
            stdout=process.stdout.strip(),
            stderr=process.stderr.strip(),
            return_code=process.returncode,
        )
    except subprocess.TimeoutExpired:
        return CommandResult(
            success=False,
            stdout="",
            stderr=f"Command timed out after {timeout} seconds",
            return_code=-1,
            timed_out=True,
        )
    except FileNotFoundError:
        return CommandResult(
            success=False,
            stdout="",
            stderr=f"Command not found: {args[0]}",
            return_code=-1,
        )
    except PermissionError:
        return CommandResult(
            success=False,
            stdout="",
            stderr=f"Permission denied: {args[0]}",
            return_code=-1,
        )
