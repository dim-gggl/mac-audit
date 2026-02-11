"""Tests for mac_audit.scanners.base BaseCheck and BaseScanner.

Verifies that the abstract base classes correctly handle execution
timing, error wrapping, and sudo gating.
"""

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck, BaseScanner


class ConcreteCheck(BaseCheck):
    """Concrete check implementation for testing."""

    check_id = "test.concrete"
    name = "Concrete Test Check"
    description = "A test check"
    section = "test"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Return a simple PASS result."""
        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=[Finding(
                check_id=self.check_id,
                title="All good",
                status=Status.PASS,
                severity=Severity.INFO,
                description="Test passed.",
            )],
        )


class ErrorCheck(BaseCheck):
    """Check that raises an exception for testing."""

    check_id = "test.error"
    name = "Error Test Check"
    description = "A check that raises"
    section = "test"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Raise an exception to test error wrapping."""
        raise RuntimeError("Something went wrong")


class SudoCheck(BaseCheck):
    """Check requiring sudo for testing."""

    check_id = "test.sudo"
    name = "Sudo Test Check"
    description = "A check that needs sudo"
    section = "test"
    requires_sudo = True

    def run(self) -> CheckResult:
        """Return a simple result."""
        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=[Finding(
                check_id=self.check_id,
                title="Sudo check passed",
                status=Status.PASS,
                severity=Severity.INFO,
                description="All good with sudo.",
            )],
        )


class TestScanner(BaseScanner):
    """Concrete scanner for testing."""

    section_id = "test"
    section_name = "Test Section"
    checks = [ConcreteCheck, SudoCheck]


class TestBaseCheckExecute:
    """Tests for BaseCheck.execute() timing and error wrapping."""

    def test_execute_returns_timed_result(self):
        """execute() returns a result with duration_ms set."""
        check = ConcreteCheck()
        result = check.execute()

        assert result.check_id == "test.concrete"
        assert result.duration_ms >= 0
        assert len(result.findings) == 1
        assert result.findings[0].status == Status.PASS

    def test_execute_catches_exceptions(self):
        """execute() catches exceptions and sets error field."""
        check = ErrorCheck()
        result = check.execute()

        assert result.error
        assert "Something went wrong" in result.error
        assert result.duration_ms >= 0


class TestBaseScannerRunAll:
    """Tests for BaseScanner.run_all() method."""

    def test_run_all_executes_all_checks(self):
        """run_all() executes all checks with sudo available."""
        scanner = TestScanner()
        section_result = scanner.run_all(sudo_available=True)

        assert section_result.section_id == "test"
        assert len(section_result.checks) == 2

    def test_run_all_skips_sudo_checks(self):
        """run_all() skips sudo checks when sudo unavailable."""
        scanner = TestScanner()
        section_result = scanner.run_all(sudo_available=False)

        assert len(section_result.checks) == 2
        sudo_result = section_result.checks[1]
        assert sudo_result.error
        assert "sudo" in sudo_result.error.lower()


class TestBaseScannerRunCheck:
    """Tests for BaseScanner.run_check() method."""

    def test_run_check_by_id(self):
        """run_check() runs the specified check."""
        scanner = TestScanner()
        result = scanner.run_check("test.concrete")

        assert result.check_id == "test.concrete"
        assert not result.error

    def test_run_check_skips_sudo(self):
        """run_check() skips sudo check when unavailable."""
        scanner = TestScanner()
        result = scanner.run_check("test.sudo", sudo_available=False)

        assert result.error
        assert "sudo" in result.error.lower()

    def test_run_check_unknown_id_raises(self):
        """run_check() raises ValueError for unknown check ID."""
        scanner = TestScanner()
        try:
            scanner.run_check("test.nonexistent")
            assert False, "Should have raised ValueError"
        except ValueError as exc:
            assert "not found" in str(exc)
