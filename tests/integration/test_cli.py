"""Integration tests for mac_audit.cli command-line interface.

Verifies that CLI commands produce expected exit codes and output
using Click's CliRunner with mocked system commands to avoid
real subprocess execution.
"""

from unittest.mock import patch

from click.testing import CliRunner

from mac_audit.cli import cli
from mac_audit.utils.command import CommandResult


# Default mock result for all system commands during CLI tests.
_DEFAULT_CMD_RESULT = CommandResult(
    success=True,
    stdout="enabled",
    stderr="",
    return_code=0,
)


class TestVersionCommand:
    """Tests for the 'version' CLI command."""

    def test_version_command(self):
        """The version command exits successfully and shows version info."""
        runner = CliRunner()
        result = runner.invoke(cli, ["version"])
        assert result.exit_code == 0
        assert "0.1.0" in result.output

    def test_version_flag(self):
        """The -V flag shows version info and exits successfully."""
        runner = CliRunner()
        result = runner.invoke(cli, ["-V"])
        assert result.exit_code == 0
        assert "0.1.0" in result.output


class TestListChecksCommand:
    """Tests for the 'list-checks' CLI command."""

    def test_list_checks_command(self, populated_registry):
        """list-checks shows available checks and exits successfully."""
        runner = CliRunner()
        result = runner.invoke(cli, ["list-checks"])
        assert result.exit_code == 0
        assert "system.sip_status" in result.output
        assert "Total:" in result.output


class TestListSectionsCommand:
    """Tests for the 'list-sections' CLI command."""

    def test_list_sections_command(self, populated_registry):
        """list-sections shows available sections and exits successfully."""
        runner = CliRunner()
        result = runner.invoke(cli, ["list-sections"])
        assert result.exit_code == 0
        assert "system" in result.output.lower()
        assert "Total:" in result.output


class TestScanCommand:
    """Tests for the 'scan' CLI command with mocked system commands."""

    def test_scan_section_system(self, populated_registry):
        """Scanning the system section with mocked commands exits successfully."""
        runner = CliRunner()
        with patch(
            "mac_audit.utils.command.run_command",
            return_value=_DEFAULT_CMD_RESULT,
        ):
            result = runner.invoke(cli, ["scan", "--section", "system", "--no-sudo"])
            assert result.exit_code == 0

    def test_unknown_section_fails(self, populated_registry):
        """Scanning an unknown section exits with code 1 and shows error."""
        runner = CliRunner()
        result = runner.invoke(cli, ["scan", "--section", "nonexistent"])
        assert result.exit_code == 1
        assert "Unknown section" in result.output
