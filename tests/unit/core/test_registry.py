"""Tests for mac_audit.core.registry scanner registration and lookup.

Verifies that scanners and checks can be registered, retrieved by ID,
and that duplicate registration and unknown lookups raise appropriate
errors.
"""

import pytest

from mac_audit.core.models import CheckResult
from mac_audit.core.registry import (
    all_checks,
    all_scanners,
    get_check,
    get_scanner,
    register_scanner,
)
from mac_audit.scanners.base import BaseCheck, BaseScanner


class _StubCheck(BaseCheck):
    """Minimal check implementation for registry tests."""

    check_id = "stub.check_one"
    name = "Stub Check One"
    description = "A stub check for testing."
    section = "stub"

    def run(self) -> CheckResult:
        """Return an empty CheckResult."""
        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
        )


class _StubCheckTwo(BaseCheck):
    """Second stub check for testing multiple checks per scanner."""

    check_id = "stub.check_two"
    name = "Stub Check Two"
    description = "Another stub check."
    section = "stub"

    def run(self) -> CheckResult:
        """Return an empty CheckResult."""
        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
        )


class _StubScanner(BaseScanner):
    """Minimal scanner implementation for registry tests."""

    section_id = "stub"
    section_name = "Stub Section"
    checks = [_StubCheck, _StubCheckTwo]


class _AnotherScanner(BaseScanner):
    """Another scanner with a different section ID."""

    section_id = "another"
    section_name = "Another Section"
    checks = []


class TestRegisterScanner:
    """Tests for register_scanner decorator functionality."""

    def test_register_scanner(self):
        """Registering a scanner makes it retrievable by section_id."""
        register_scanner(_StubScanner)
        scanner = get_scanner("stub")
        assert scanner is _StubScanner

    def test_register_duplicate_raises(self):
        """Registering two scanners with the same section_id raises ValueError."""
        register_scanner(_StubScanner)
        with pytest.raises(ValueError, match="already registered"):
            register_scanner(_StubScanner)

    def test_register_returns_class(self):
        """register_scanner returns the scanner class unchanged."""
        result = register_scanner(_StubScanner)
        assert result is _StubScanner


class TestGetScanner:
    """Tests for get_scanner lookup functionality."""

    def test_get_scanner_unknown_raises(self):
        """Looking up an unregistered section_id raises KeyError."""
        with pytest.raises(KeyError, match="No scanner registered"):
            get_scanner("nonexistent")

    def test_get_scanner_returns_correct_class(self):
        """get_scanner returns the exact class that was registered."""
        register_scanner(_StubScanner)
        register_scanner(_AnotherScanner)
        assert get_scanner("stub") is _StubScanner
        assert get_scanner("another") is _AnotherScanner


class TestGetCheck:
    """Tests for get_check lookup functionality."""

    def test_get_check(self):
        """Registered scanner checks are retrievable by check_id."""
        register_scanner(_StubScanner)
        check = get_check("stub.check_one")
        assert check is _StubCheck

    def test_get_check_second(self):
        """All checks from a scanner are registered individually."""
        register_scanner(_StubScanner)
        check = get_check("stub.check_two")
        assert check is _StubCheckTwo

    def test_get_check_unknown_raises(self):
        """Looking up an unregistered check_id raises KeyError."""
        with pytest.raises(KeyError, match="No check registered"):
            get_check("nonexistent.check")


class TestAllScanners:
    """Tests for all_scanners listing functionality."""

    def test_all_scanners_empty(self):
        """Returns empty list when no scanners are registered."""
        assert all_scanners() == []

    def test_all_scanners(self):
        """Returns all registered scanner classes in order."""
        register_scanner(_StubScanner)
        register_scanner(_AnotherScanner)
        scanners = all_scanners()
        assert len(scanners) == 2
        assert scanners[0] is _StubScanner
        assert scanners[1] is _AnotherScanner


class TestAllChecks:
    """Tests for all_checks listing functionality."""

    def test_all_checks_empty(self):
        """Returns empty list when no scanners are registered."""
        assert all_checks() == []

    def test_all_checks(self):
        """Returns all check classes from all registered scanners."""
        register_scanner(_StubScanner)
        checks = all_checks()
        assert len(checks) == 2
        assert _StubCheck in checks
        assert _StubCheckTwo in checks
