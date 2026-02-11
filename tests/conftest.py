"""Shared pytest fixtures for mac-audit test suite.

Provides reusable fixtures for mock commands, sample data objects,
and registry reset to ensure test isolation across the entire suite.
"""

from datetime import datetime, timezone
from unittest.mock import patch

import pytest

from mac_audit.core.models import (
    AuditConfig,
    AuditReport,
    CheckResult,
    Finding,
    ScanMode,
    SectionResult,
    Severity,
    Status,
)
from mac_audit.core.registry import reset_registry
from mac_audit.utils.command import CommandResult


def _populate_registry():
    """Re-register all scanners by importing their modules.

    Because Python caches module imports, re-importing does not
    re-execute the @register_scanner decorator. This function
    directly calls register_scanner for each scanner class that
    has already been imported.
    """
    from mac_audit.core.registry import register_scanner, _scanners

    # Only repopulate if registry is empty (after a reset)
    if _scanners:
        return

    from mac_audit.scanners.applications import ApplicationsScanner
    from mac_audit.scanners.firewall import FirewallScanner
    from mac_audit.scanners.network import NetworkScanner
    from mac_audit.scanners.persistence import PersistenceScanner
    from mac_audit.scanners.privacy import PrivacyScanner
    from mac_audit.scanners.system import SystemScanner

    for scanner_cls in [
        SystemScanner,
        NetworkScanner,
        FirewallScanner,
        ApplicationsScanner,
        PrivacyScanner,
        PersistenceScanner,
    ]:
        if scanner_cls.section_id not in _scanners:
            register_scanner(scanner_cls)


@pytest.fixture(autouse=True)
def reset_registry_fixture():
    """Reset the scanner registry before each test.

    Autouse fixture that clears all registered scanners and checks
    to prevent cross-test contamination from import side effects.
    """
    reset_registry()
    yield
    reset_registry()


@pytest.fixture()
def populated_registry():
    """Populate the scanner registry with all scanner modules.

    Use this fixture in integration tests that need the registry
    fully populated (e.g., CLI tests that list checks or run scans).
    """
    _populate_registry()


@pytest.fixture()
def mock_command():
    """Provide a helper to patch run_command at a given module path.

    Returns a function that accepts a target module path and a
    CommandResult, and returns the active mock object.

    Usage::

        def test_something(mock_command):
            mock = mock_command(
                "mac_audit.checks.system.sip_status.run_command",
                CommandResult(success=True, stdout="enabled", stderr="", return_code=0),
            )
    """

    def _mock(target: str, result: CommandResult):
        patcher = patch(target, return_value=result)
        mock_obj = patcher.start()
        return mock_obj, patcher

    return _mock


@pytest.fixture()
def sample_finding() -> Finding:
    """Return a FAIL finding with CRITICAL severity for testing."""
    return Finding(
        check_id="system.sip_status",
        title="System Integrity Protection is DISABLED",
        status=Status.FAIL,
        severity=Severity.CRITICAL,
        description="SIP is disabled. System files are unprotected.",
        details={"raw_output": "System Integrity Protection status: disabled."},
        recommendation="Re-enable SIP via Recovery Mode.",
        remediation_command="csrutil enable",
        requires_sudo=False,
    )


@pytest.fixture()
def sample_check_result(sample_finding: Finding) -> CheckResult:
    """Return a CheckResult containing mixed findings.

    Includes one FAIL finding and one PASS finding to exercise
    result aggregation logic.
    """
    pass_finding = Finding(
        check_id="system.gatekeeper",
        title="Gatekeeper is enabled",
        status=Status.PASS,
        severity=Severity.INFO,
        description="Gatekeeper is enforcing app source restrictions.",
    )
    return CheckResult(
        check_id="system.sip_status",
        check_name="System Integrity Protection",
        section="system",
        duration_ms=12.5,
        findings=[sample_finding, pass_finding],
    )


@pytest.fixture()
def sample_section_result(sample_check_result: CheckResult) -> SectionResult:
    """Return a SectionResult containing the sample check result."""
    return SectionResult(
        section_id="system",
        section_name="System Configuration",
        checks=[sample_check_result],
        score=75.0,
        duration_ms=42.0,
    )


@pytest.fixture()
def sample_report(sample_section_result: SectionResult) -> AuditReport:
    """Return a complete AuditReport with one section for testing."""
    return AuditReport(
        report_id="test-1234",
        timestamp=datetime(2025, 1, 15, 10, 30, 0, tzinfo=timezone.utc),
        mac_os_version="15.2",
        hostname="test-mac.local",
        scan_mode=ScanMode.FULL,
        sections=[sample_section_result],
        overall_score=75.0,
        duration_ms=42.0,
        metadata={"version": "0.1.0"},
    )


@pytest.fixture()
def audit_config() -> AuditConfig:
    """Return a default AuditConfig for testing."""
    return AuditConfig()
