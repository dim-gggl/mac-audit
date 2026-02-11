"""Command-line interface definition for mac-audit.

Defines all Click commands, groups, and options that compose the
mac-audit CLI tool. Uses rich-click for enhanced terminal rendering
with the application's cybersecurity color scheme.
"""

import json

import mac_audit.scanners.applications  # noqa: F401
import mac_audit.scanners.firewall  # noqa: F401
import mac_audit.scanners.network  # noqa: F401
import mac_audit.scanners.persistence  # noqa: F401
import mac_audit.scanners.privacy  # noqa: F401
import mac_audit.scanners.system  # noqa: F401
import rich_click as click

from pathlib import Path
from rich.console import Console

from mac_audit import __version__
from mac_audit.core.models import AuditConfig, AuditReport, OutputFormat, ScanMode
from mac_audit.core.registry import all_checks, all_scanners, all_section_ids
from mac_audit.core.runner import AuditRunner
from mac_audit.interactive import InteractiveMenu
from mac_audit.reports.terminal import TerminalRenderer
from mac_audit.ui.logo import print_logo
from mac_audit.ui.theme import AUDIT_THEME, COLORS, configure_rich_click
from mac_audit.utils.platform import get_architecture, get_hostname, get_macos_version

# Apply theme to rich-click globally
configure_rich_click()


def _import_scanners() -> None:
    """Trigger import of all scanner modules to populate the registry.

    Scanner modules register themselves via the @register_scanner
    decorator at import time. This function is a no-op as scanners
    are imported at module level, but kept for explicit documentation.
    """


def _resolve_formats(fmt: str) -> list[OutputFormat]:
    """Convert a format CLI option string to OutputFormat list.

    Args:
        fmt: Format string from CLI (terminal, json, html, all).

    Returns:
        List of OutputFormat enum values to generate.
    """
    mapping = {
        "terminal": [OutputFormat.TERMINAL],
        "json": [OutputFormat.TERMINAL, OutputFormat.JSON],
        "html": [OutputFormat.TERMINAL, OutputFormat.HTML],
        "all": [OutputFormat.ALL],
    }
    return mapping.get(fmt, [OutputFormat.TERMINAL])


@click.group(invoke_without_command=True)
@click.option("--version", "-V", is_flag=True, help="Show version and exit.")
@click.option("--no-color", is_flag=True, help="Disable colored output.")
@click.pass_context
def cli(ctx: click.Context, version: bool, no_color: bool) -> None:
    """mac-audit: A comprehensive macOS security audit tool.

    Run without a subcommand to launch the interactive menu.
    """
    ctx.ensure_object(dict)
    ctx.obj["no_color"] = no_color

    if version:
        _show_version(no_color=no_color)
        return

    if not ctx.invoked_subcommand:
        _import_scanners()
        _launch_interactive()


@cli.command()
@click.option(
    "--section", "-s",
    type=str,
    default="",
    help="Target a specific section (e.g., system, network, firewall).",
)
@click.option(
    "--output", "-o",
    type=str,
    default="./mac-audit-reports",
    help="Output directory for report files.",
)
@click.option(
    "--format", "-f", "fmt",
    type=click.Choice(["terminal", "json", "html", "all"], case_sensitive=False),
    default="terminal",
    help="Report output format.",
)
@click.option("--verbose", "-v", is_flag=True, help="Enable verbose output.")
@click.option("--quiet", "-q", is_flag=True, help="Minimal output.")
@click.option("--sudo/--no-sudo", default=False, help="Pre-authorize sudo.")
def scan(
    section: str,
    output: str,
    fmt: str,
    verbose: bool,
    quiet: bool,
    sudo: bool,
) -> None:
    """Run a security scan.

    Without --section, runs a full deep scan of all sections.
    With --section, targets only the specified section.
    """
    _import_scanners()

    if section:
        valid_sections = all_section_ids()
        if section not in valid_sections:
            console = Console(theme=AUDIT_THEME)
            console.print(
                f"[danger]Unknown section '{section}'. "
                f"Valid sections: {', '.join(valid_sections)}[/danger]"
            )
            raise SystemExit(1)
        scan_mode = ScanMode.SECTION
    else:
        scan_mode = ScanMode.FULL

    config = AuditConfig(
        scan_mode=scan_mode,
        target_section=section,
        output_dir=output,
        output_formats=_resolve_formats(fmt),
        sudo_authorized=sudo,
        sudo_declined=not sudo,
        verbose=verbose,
    )

    runner = AuditRunner(config)
    report = runner.run()
    generated = runner.generate_reports(report)

    if generated:
        console = Console(theme=AUDIT_THEME)
        for path in generated:
            console.print(f"[success]Report saved:[/success] {path}")


@cli.command("check")
@click.argument("check_name")
@click.option(
    "--output", "-o",
    type=str,
    default="./mac-audit-reports",
    help="Output directory for report files.",
)
@click.option(
    "--format", "-f", "fmt",
    type=click.Choice(["terminal", "json", "html", "all"], case_sensitive=False),
    default="terminal",
    help="Report output format.",
)
@click.option("--sudo/--no-sudo", default=False, help="Pre-authorize sudo.")
def run_check(check_name: str, output: str, fmt: str, sudo: bool) -> None:
    """Run a single specific security check by name.

    CHECK_NAME is the fully qualified check ID (e.g., system.sip_status).
    """
    _import_scanners()

    config = AuditConfig(
        scan_mode=ScanMode.CHECK,
        target_check=check_name,
        output_dir=output,
        output_formats=_resolve_formats(fmt),
        sudo_authorized=sudo,
        sudo_declined=not sudo,
    )

    runner = AuditRunner(config)
    report = runner.run()
    generated = runner.generate_reports(report)

    if generated:
        console = Console(theme=AUDIT_THEME)
        for path in generated:
            console.print(f"[success]Report saved:[/success] {path}")


@cli.command("list-checks")
def list_checks() -> None:
    """Display all available individual checks."""
    _import_scanners()
    console = Console(theme=AUDIT_THEME)
    print_logo(console)

    checks = all_checks()
    current_section = ""

    for check_cls in checks:
        if check_cls.section != current_section:
            current_section = check_cls.section
            console.print(f"\n[header]{current_section.upper()}[/header]")

        sudo_tag = f" [{COLORS['warning']}](sudo)[/]" if check_cls.requires_sudo else ""
        console.print(
            f"  [{COLORS['primary']}]{check_cls.check_id:<35}[/] "
            f"{check_cls.name}{sudo_tag}"
        )

    console.print(f"\n[{COLORS['muted']}]Total: {len(checks)} checks[/]")


@cli.command("list-sections")
def list_sections() -> None:
    """Display all available scan sections."""
    _import_scanners()
    console = Console(theme=AUDIT_THEME)
    print_logo(console)

    scanners = all_scanners()
    for scanner_cls in scanners:
        check_count = len(scanner_cls.checks)
        sudo_checks = sum(1 for c in scanner_cls.checks if c.requires_sudo)
        sudo_info = f" ({sudo_checks} require sudo)" if sudo_checks else ""

        console.print(
            f"  [{COLORS['primary']}]{scanner_cls.section_id:<15}[/] "
            f"{scanner_cls.section_name} "
            f"[{COLORS['muted']}]({check_count} checks{sudo_info})[/]"
        )

    console.print(f"\n[{COLORS['muted']}]Total: {len(scanners)} sections[/]")


@cli.command()
def version() -> None:
    """Display mac-audit version and system information."""
    _show_version()


@cli.command("report")
@click.argument("report_path", type=click.Path(exists=True))
def render_report(report_path: str) -> None:
    """Re-render a previously saved JSON audit report.

    REPORT_PATH is the path to a mac-audit JSON report file.
    The report is loaded and displayed in the terminal using the
    same renderer as a live scan.
    """
    filepath = Path(report_path)
    console = Console(theme=AUDIT_THEME)

    try:
        raw_data = filepath.read_text(encoding="utf-8")
        data = json.loads(raw_data)
    except (json.JSONDecodeError, OSError) as exc:
        console.print(f"[danger]Failed to load report: {exc}[/danger]")
        raise SystemExit(1)

    try:
        report = _deserialize_report(data)
    except (KeyError, TypeError, ValueError) as exc:
        console.print(f"[danger]Invalid report format: {exc}[/danger]")
        raise SystemExit(1)

    renderer = TerminalRenderer(report, console)
    renderer.render()


def _deserialize_report(data: dict) -> AuditReport:
    """Reconstruct an AuditReport from a JSON-deserialized dictionary.

    Args:
        data: Dictionary parsed from a JSON report file.

    Returns:
        Reconstructed AuditReport instance.
    """
    from datetime import datetime, timezone

    from mac_audit.core.models import (
        CheckResult,
        Finding,
        SectionResult,
        Severity,
        Status,
    )

    sections = []
    for section_data in data.get("sections", []):
        checks = []
        for check_data in section_data.get("checks", []):
            findings = []
            for f_data in check_data.get("findings", []):
                findings.append(Finding(
                    check_id=f_data.get("check_id", ""),
                    title=f_data.get("title", ""),
                    status=Status(f_data.get("status", "pass")),
                    severity=Severity(f_data.get("severity", "info")),
                    description=f_data.get("description", ""),
                    details=f_data.get("details", {}),
                    recommendation=f_data.get("recommendation", ""),
                    remediation_command=f_data.get("remediation_command", ""),
                    requires_sudo=f_data.get("requires_sudo", False),
                ))
            checks.append(CheckResult(
                check_id=check_data.get("check_id", ""),
                check_name=check_data.get("check_name", ""),
                section=check_data.get("section", ""),
                duration_ms=check_data.get("duration_ms", 0),
                findings=findings,
                error=check_data.get("error", ""),
            ))
        sections.append(SectionResult(
            section_id=section_data.get("section_id", ""),
            section_name=section_data.get("section_name", ""),
            checks=checks,
            score=section_data.get("score", 0),
            duration_ms=section_data.get("duration_ms", 0),
        ))

    timestamp_str = data.get("timestamp", "")
    if timestamp_str:
        try:
            timestamp = datetime.fromisoformat(timestamp_str)
        except ValueError:
            timestamp = datetime.now(timezone.utc)
    else:
        timestamp = datetime.now(timezone.utc)

    return AuditReport(
        report_id=data.get("report_id", "unknown"),
        timestamp=timestamp,
        mac_os_version=data.get("mac_os_version", "unknown"),
        hostname=data.get("hostname", "unknown"),
        scan_mode=ScanMode(data.get("scan_mode", "full")),
        sections=sections,
        overall_score=data.get("overall_score", 0),
        duration_ms=data.get("duration_ms", 0),
        metadata=data.get("metadata", {}),
    )


def _show_version(no_color: bool = False) -> None:
    """Print version and system information.

    Args:
        no_color: If True, disables colored output.
    """
    console = Console(theme=AUDIT_THEME, no_color=no_color)
    print_logo(console)
    console.print(f"  [{COLORS['muted']}]Version:[/]  {__version__}")
    console.print(f"  [{COLORS['muted']}]macOS:[/]    {get_macos_version()}")
    console.print(f"  [{COLORS['muted']}]Arch:[/]     {get_architecture()}")
    console.print(f"  [{COLORS['muted']}]Host:[/]     {get_hostname()}")
    console.print()


def _launch_interactive() -> None:
    """Launch the interactive menu system."""
    menu = InteractiveMenu()
    menu.run()
