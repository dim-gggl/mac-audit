"""Audit execution orchestrator.

Coordinates the full lifecycle of a security audit: resolving which
scanners and checks to run based on configuration, executing them
with progress feedback, collecting results, computing scores, and
triggering report generation.
"""

import time
import uuid
from datetime import datetime, timezone
from pathlib import Path

from rich.console import Console

from mac_audit import __version__
from mac_audit.core.models import (
    AuditConfig,
    AuditReport,
    CheckResult,
    OutputFormat,
    ScanMode,
    SectionResult,
)
from mac_audit.core.registry import all_scanners, get_check, get_scanner
from mac_audit.core.scoring import compute_overall_score, compute_section_score
from mac_audit.core.sudo import SudoManager
from mac_audit.reports.html_export import HtmlExporter
from mac_audit.reports.json_export import JsonExporter
from mac_audit.reports.terminal import TerminalRenderer
from mac_audit.ui.spinners import AuditProgress
from mac_audit.ui.theme import AUDIT_THEME
from mac_audit.utils.platform import get_hostname, get_macos_version


class AuditRunner:
    """Orchestrates the execution of a security audit.

    Determines which scanners and checks to run based on the provided
    configuration, executes them with progress feedback, computes
    security scores, and generates reports in all requested formats.

    Attributes:
        config: The audit configuration specifying what to scan.
        sudo_manager: Handles sudo elevation requests.
        console: Rich console for terminal output.
    """

    def __init__(self, config: AuditConfig) -> None:
        """Initialize the audit runner with the given configuration.

        Args:
            config: Runtime audit configuration.
        """
        self.config = config
        self.sudo_manager = SudoManager(
            pre_authorized=config.sudo_authorized,
            pre_declined=config.sudo_declined,
        )
        self.console = Console(theme=AUDIT_THEME)

    def run(self) -> AuditReport:
        """Execute the audit according to configuration.

        Dispatches to the appropriate scan method based on scan_mode,
        then computes scores and assembles the final report.

        Returns:
            The complete audit report with all findings and scores.
        """
        start = time.perf_counter()

        if self.config.scan_mode == ScanMode.FULL:
            sections = self._run_full_scan()
        elif self.config.scan_mode == ScanMode.SECTION:
            sections = self._run_section_scan()
        else:
            sections = self._run_single_check()

        elapsed_ms = (time.perf_counter() - start) * 1000

        report = AuditReport(
            report_id=str(uuid.uuid4())[:8],
            timestamp=datetime.now(timezone.utc),
            mac_os_version=get_macos_version(),
            hostname=get_hostname(),
            scan_mode=self.config.scan_mode,
            sections=sections,
            duration_ms=elapsed_ms,
            metadata={"version": __version__},
        )

        # Compute scores for each section and the overall report
        for section in report.sections:
            section.score = compute_section_score(section)

        report.overall_score = compute_overall_score(report)

        return report

    def generate_reports(self, report: AuditReport) -> list[str]:
        """Generate report files in all configured formats.

        Args:
            report: The completed audit report to render.

        Returns:
            List of file paths for generated report files.
        """
        output_dir = Path(self.config.output_dir)
        generated: list[str] = []
        formats = self.config.output_formats

        # Expand ALL to individual formats
        if OutputFormat.ALL in formats:
            formats = [OutputFormat.TERMINAL, OutputFormat.JSON, OutputFormat.HTML]

        if OutputFormat.TERMINAL in formats:
            renderer = TerminalRenderer(report, self.console)
            renderer.render()

        if OutputFormat.JSON in formats:
            exporter_json = JsonExporter(report)
            path = exporter_json.export(output_dir)
            generated.append(str(path))

        if OutputFormat.HTML in formats:
            exporter_html = HtmlExporter(report)
            path = exporter_html.export(output_dir)
            generated.append(str(path))

        return generated

    def _run_full_scan(self) -> list[SectionResult]:
        """Execute all scanners for a full system audit.

        Returns:
            List of section results from all registered scanners.
        """
        scanners = all_scanners()
        total_checks = sum(len(s.checks) for s in scanners)

        progress = AuditProgress(
            self.console,
            [s.section_name for s in scanners],
            total_checks,
        )
        progress.start()

        sections: list[SectionResult] = []
        for scanner_cls in scanners:
            scanner = scanner_cls()
            sudo_available = self._ensure_sudo_if_needed(scanner_cls)

            section_result = self._run_scanner_with_progress(
                scanner, sudo_available, progress
            )
            sections.append(section_result)
            progress.complete_section(scanner_cls.section_name)

        progress.finish()
        return sections

    def _run_section_scan(self) -> list[SectionResult]:
        """Execute all checks within a single section.

        Returns:
            List containing a single section result.
        """
        scanner_cls = get_scanner(self.config.target_section)
        scanner = scanner_cls()
        sudo_available = self._ensure_sudo_if_needed(scanner_cls)

        progress = AuditProgress(
            self.console,
            [scanner_cls.section_name],
            len(scanner_cls.checks),
        )
        progress.start()

        section_result = self._run_scanner_with_progress(
            scanner, sudo_available, progress
        )
        progress.complete_section(scanner_cls.section_name)
        progress.finish()

        return [section_result]

    def _run_single_check(self) -> list[SectionResult]:
        """Execute a single specific check.

        Returns:
            List containing a section result with one check result.
        """
        check_cls = get_check(self.config.target_check)
        section_id = check_cls.section

        sudo_available = False
        if check_cls.requires_sudo:
            sudo_available = self.sudo_manager.ensure_sudo(
                f"The '{check_cls.name}' check requires elevated privileges."
            )

        check = check_cls()
        result = check.execute()

        return [SectionResult(
            section_id=section_id,
            section_name=section_id.title(),
            checks=[result],
        )]

    def _run_scanner_with_progress(
        self,
        scanner: object,
        sudo_available: bool,
        progress: AuditProgress,
    ) -> SectionResult:
        """Execute a scanner's checks with progress tracking.

        Runs each check individually to provide per-check progress
        updates rather than running the scanner's bulk run_all method.

        Args:
            scanner: The scanner instance to run.
            sudo_available: Whether sudo is available.
            progress: Progress tracker to update.

        Returns:
            The aggregated section result.
        """
        scanner_cls = type(scanner)
        start = time.perf_counter()
        results: list[CheckResult] = []

        for check_cls in scanner_cls.checks:
            progress.update_check(scanner_cls.section_name, check_cls.name)

            if check_cls.requires_sudo and not sudo_available:
                check_result = CheckResult(
                    check_id=check_cls.check_id,
                    check_name=check_cls.name,
                    section=scanner_cls.section_id,
                    error="Skipped: sudo not available",
                )
            else:
                check = check_cls()
                check_result = check.execute()

            results.append(check_result)

            # Determine display status from findings
            status = "pass"
            if check_result.error:
                status = "skipped" if "Skipped" in check_result.error else "error"
            elif check_result.findings:
                statuses = [f.status.value for f in check_result.findings]
                if "fail" in statuses:
                    status = "fail"
                elif "warning" in statuses:
                    status = "warning"

            progress.complete_check(
                scanner_cls.section_name, check_cls.name, status
            )

        elapsed_ms = (time.perf_counter() - start) * 1000

        return SectionResult(
            section_id=scanner_cls.section_id,
            section_name=scanner_cls.section_name,
            checks=results,
            duration_ms=elapsed_ms,
        )

    def _ensure_sudo_if_needed(self, scanner_cls: type) -> bool:
        """Check if any checks in a scanner need sudo and request it.

        Args:
            scanner_cls: The scanner class to inspect.

        Returns:
            True if sudo is available (or not needed), False otherwise.
        """
        needs_sudo = any(c.requires_sudo for c in scanner_cls.checks)
        if not needs_sudo:
            return False
        return self.sudo_manager.ensure_sudo(
            f"Some checks in '{scanner_cls.section_name}' require elevated privileges."
        )
