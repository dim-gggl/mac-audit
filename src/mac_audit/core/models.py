"""Data models for audit results, configuration, and reporting.

All structured data flowing through mac-audit is represented by
these dataclasses and enums, ensuring type safety and consistent
serialization across the entire application.
"""

import dataclasses
import enum
from datetime import datetime
from typing import Any


class Severity(enum.Enum):
    """Severity level for a security finding.

    Attributes:
        CRITICAL: Immediate action required, system is actively vulnerable.
        HIGH: Significant risk that should be addressed promptly.
        MEDIUM: Moderate risk worth investigating.
        LOW: Minor concern with limited impact.
        INFO: Informational, no direct security impact.
    """

    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class Status(enum.Enum):
    """Status of a security check result.

    Attributes:
        PASS: The check passed with no issues found.
        FAIL: The check found a security issue.
        WARNING: The check found a potential concern.
        ERROR: The check could not complete due to an error.
        SKIPPED: The check was skipped (e.g., sudo declined).
    """

    PASS = "pass"
    FAIL = "fail"
    WARNING = "warning"
    ERROR = "error"
    SKIPPED = "skipped"


class ScanMode(enum.Enum):
    """Scan execution mode.

    Attributes:
        FULL: Complete deep scan of all sections.
        SECTION: Targeted scan of a single section.
        CHECK: Execution of a single specific check.
    """

    FULL = "full"
    SECTION = "section"
    CHECK = "check"


class OutputFormat(enum.Enum):
    """Report output format.

    Attributes:
        TERMINAL: Rich terminal display.
        JSON: Structured JSON file export.
        HTML: Standalone HTML report.
        ALL: Generate all available formats.
    """

    TERMINAL = "terminal"
    JSON = "json"
    HTML = "html"
    ALL = "all"


@dataclasses.dataclass
class Finding:
    """A single security finding produced by a check.

    Represents one discrete observation or issue discovered during
    a security check, including its severity, description, and
    optional remediation guidance.

    Attributes:
        check_id: Unique identifier for the check that produced this finding.
        title: Human-readable title of the finding.
        status: Pass/fail/warning status of this finding.
        severity: How severe the finding is.
        description: Detailed explanation of what was found.
        details: Raw data or additional context as key-value pairs.
        recommendation: Suggested remediation action in human-readable form.
        remediation_command: Shell command that would fix the issue, empty if
            no automated fix is available.
        requires_sudo: Whether the remediation requires elevated privileges.
    """

    check_id: str
    title: str
    status: Status
    severity: Severity
    description: str
    details: dict[str, Any] = dataclasses.field(default_factory=dict)
    recommendation: str = ""
    remediation_command: str = ""
    requires_sudo: bool = False


@dataclasses.dataclass
class CheckResult:
    """Result container for a single security check execution.

    Groups all findings from one check along with execution metadata
    such as timing and error information.

    Attributes:
        check_id: Unique identifier matching the check module.
        check_name: Human-readable name displayed in reports.
        section: Which scan section this check belongs to.
        duration_ms: Execution time in milliseconds.
        findings: List of individual findings produced by this check.
        error: Error message if the check failed to execute, empty otherwise.
    """

    check_id: str
    check_name: str
    section: str
    duration_ms: float = 0.0
    findings: list[Finding] = dataclasses.field(default_factory=list)
    error: str = ""


@dataclasses.dataclass
class SectionResult:
    """Aggregated results for an entire scan section.

    Collects all check results within a section and computes
    the section-level security score.

    Attributes:
        section_id: Unique section identifier (e.g., 'network').
        section_name: Human-readable section name for display.
        checks: Ordered list of check results within this section.
        score: Computed security score for this section (0-100).
        duration_ms: Total section execution time in milliseconds.
    """

    section_id: str
    section_name: str
    checks: list[CheckResult] = dataclasses.field(default_factory=list)
    score: float = 100.0
    duration_ms: float = 0.0


@dataclasses.dataclass
class AuditReport:
    """Complete audit report containing all scan results.

    The top-level data structure that holds every piece of information
    produced by an audit run, from system metadata to scored findings
    across all sections.

    Attributes:
        report_id: Unique identifier for this report run.
        timestamp: When the audit was executed.
        mac_os_version: macOS version string of the audited system.
        hostname: Machine hostname.
        scan_mode: Which scan mode was used (full, section, or check).
        sections: All section results in execution order.
        overall_score: Aggregate weighted security score (0-100).
        duration_ms: Total audit execution time in milliseconds.
        metadata: Additional context such as mac-audit version.
    """

    report_id: str
    timestamp: datetime
    mac_os_version: str
    hostname: str
    scan_mode: ScanMode
    sections: list[SectionResult] = dataclasses.field(default_factory=list)
    overall_score: float = 100.0
    duration_ms: float = 0.0
    metadata: dict[str, Any] = dataclasses.field(default_factory=dict)


@dataclasses.dataclass
class AuditConfig:
    """Runtime configuration for an audit execution.

    Encapsulates all user-provided settings that control which
    scans to run, where to write output, and how to handle
    privilege escalation.

    Attributes:
        scan_mode: Full, section, or single check mode.
        target_section: Section name if mode is SECTION, empty otherwise.
        target_check: Check ID if mode is CHECK, empty otherwise.
        output_dir: Directory path for writing report files.
        output_formats: Which report formats to generate.
        sudo_authorized: Whether sudo has been pre-authorized via CLI flag.
        sudo_declined: Whether sudo has been explicitly declined via CLI flag.
        verbose: Whether to enable verbose output.
    """

    scan_mode: ScanMode = ScanMode.FULL
    target_section: str = ""
    target_check: str = ""
    output_dir: str = "./mac-audit-reports"
    output_formats: list[OutputFormat] = dataclasses.field(
        default_factory=lambda: [OutputFormat.TERMINAL]
    )
    sudo_authorized: bool = False
    sudo_declined: bool = False
    verbose: bool = False
