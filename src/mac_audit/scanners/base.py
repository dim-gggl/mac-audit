"""Abstract base classes for security scanners and checks.

Every scan section implements a concrete scanner by subclassing
BaseScanner and registering its checks. This provides a uniform
interface for the audit runner to discover and execute checks.
Each individual check subclasses BaseCheck and implements the
run() method with its specific security verification logic.
"""

import abc
import time
from typing import ClassVar

from mac_audit.core.models import CheckResult, SectionResult, Status


class BaseCheck(abc.ABC):
    """Abstract base for a single security check.

    Each check examines one specific aspect of the system's security
    posture (e.g., open ports, SIP status, file permissions) and
    returns structured findings.

    Attributes:
        check_id: Unique dot-notation identifier (e.g., 'network.open_ports').
        name: Human-readable name for display in reports.
        description: Brief explanation of what this check examines.
        section: Parent section identifier (e.g., 'network').
        requires_sudo: Whether this check needs elevated privileges to run.
    """

    check_id: ClassVar[str]
    name: ClassVar[str]
    description: ClassVar[str]
    section: ClassVar[str]
    requires_sudo: ClassVar[bool] = False

    @abc.abstractmethod
    def run(self) -> CheckResult:
        """Execute the security check and return structured results.

        Implementations should catch all exceptions internally and
        return a CheckResult with the error field populated rather
        than propagating exceptions.

        Returns:
            A CheckResult containing all findings from this check.
        """
        ...

    def execute(self) -> CheckResult:
        """Run the check with timing and error wrapping.

        Calls run() and measures execution time. If run() raises
        an unexpected exception, it is caught and converted into
        an error CheckResult.

        Returns:
            A timed CheckResult, potentially with error information.
        """
        start = time.perf_counter()
        try:
            result = self.run()
        except Exception as exc:
            result = CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                error=f"Unexpected error: {exc}",
            )
        elapsed_ms = (time.perf_counter() - start) * 1000
        result.duration_ms = elapsed_ms
        return result


class BaseScanner(abc.ABC):
    """Abstract base for a scan section that groups related checks.

    A scanner represents a logical section of the audit (e.g., network,
    system, privacy). It holds references to all check classes belonging
    to that section and orchestrates their execution.

    Attributes:
        section_id: Unique section identifier (e.g., 'network').
        section_name: Human-readable section name for display.
        checks: Ordered list of check classes in this section.
    """

    section_id: ClassVar[str]
    section_name: ClassVar[str]
    checks: ClassVar[list[type[BaseCheck]]]

    def run_all(self, sudo_available: bool = False) -> SectionResult:
        """Execute all checks in this section sequentially.

        Checks requiring sudo are skipped if sudo is not available,
        producing a SKIPPED status finding instead of failing.

        Args:
            sudo_available: Whether sudo elevation is available for
                checks that require it.

        Returns:
            Aggregated section result with all check outcomes.
        """
        start = time.perf_counter()
        results: list[CheckResult] = []

        for check_cls in self.checks:
            if check_cls.requires_sudo and not sudo_available:
                results.append(CheckResult(
                    check_id=check_cls.check_id,
                    check_name=check_cls.name,
                    section=self.section_id,
                    error="Skipped: sudo not available",
                ))
                continue
            check = check_cls()
            results.append(check.execute())

        elapsed_ms = (time.perf_counter() - start) * 1000

        return SectionResult(
            section_id=self.section_id,
            section_name=self.section_name,
            checks=results,
            duration_ms=elapsed_ms,
        )

    def run_check(self, check_id: str, sudo_available: bool = False) -> CheckResult:
        """Execute a single check by its ID.

        Args:
            check_id: The unique identifier of the check to run.
            sudo_available: Whether sudo elevation is available.

        Returns:
            The result of the specified check.

        Raises:
            ValueError: If the check_id is not found in this section.
        """
        for check_cls in self.checks:
            if check_cls.check_id == check_id:
                if check_cls.requires_sudo and not sudo_available:
                    return CheckResult(
                        check_id=check_cls.check_id,
                        check_name=check_cls.name,
                        section=self.section_id,
                        error="Skipped: sudo not available",
                    )
                check = check_cls()
                return check.execute()

        raise ValueError(
            f"Check '{check_id}' not found in section '{self.section_id}'"
        )
