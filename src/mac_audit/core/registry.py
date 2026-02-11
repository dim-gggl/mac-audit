"""Scanner registry for discovering and managing all scan sections.

Provides a central catalog of all registered scanners and their
checks, enabling dynamic lookup by section ID or check ID. Scanners
self-register at import time using the @register_scanner decorator.
"""

from mac_audit.scanners.base import BaseCheck, BaseScanner

_scanners: dict[str, type[BaseScanner]] = {}
_checks: dict[str, type[BaseCheck]] = {}


def register_scanner(scanner_cls: type[BaseScanner]) -> type[BaseScanner]:
    """Class decorator that registers a scanner in the global registry.

    Also registers all checks belonging to the scanner for individual
    lookup by check_id.

    Args:
        scanner_cls: The scanner class to register.

    Returns:
        The same scanner class, unmodified.

    Raises:
        ValueError: If a scanner with the same section_id is already
            registered.
    """
    section_id = scanner_cls.section_id
    if section_id in _scanners:
        raise ValueError(
            f"Scanner already registered for section '{section_id}'"
        )

    _scanners[section_id] = scanner_cls

    for check_cls in scanner_cls.checks:
        _checks[check_cls.check_id] = check_cls

    return scanner_cls


def get_scanner(section_id: str) -> type[BaseScanner]:
    """Retrieve a scanner class by its section ID.

    Args:
        section_id: The unique section identifier (e.g., 'network').

    Returns:
        The registered scanner class for that section.

    Raises:
        KeyError: If no scanner is registered for the given section ID.
    """
    if section_id not in _scanners:
        raise KeyError(f"No scanner registered for section '{section_id}'")
    return _scanners[section_id]


def get_check(check_id: str) -> type[BaseCheck]:
    """Retrieve a check class by its full check ID.

    Args:
        check_id: The fully qualified check ID (e.g., 'network.open_ports').

    Returns:
        The registered check class.

    Raises:
        KeyError: If no check is registered with the given ID.
    """
    if check_id not in _checks:
        raise KeyError(f"No check registered with ID '{check_id}'")
    return _checks[check_id]


def all_scanners() -> list[type[BaseScanner]]:
    """Return all registered scanner classes in registration order.

    Returns:
        Ordered list of all scanner classes.
    """
    return list(_scanners.values())


def all_checks() -> list[type[BaseCheck]]:
    """Return all registered check classes in registration order.

    Returns:
        Ordered list of all check classes.
    """
    return list(_checks.values())


def all_section_ids() -> list[str]:
    """Return all registered section IDs in registration order.

    Returns:
        Ordered list of section identifier strings.
    """
    return list(_scanners.keys())


def reset_registry() -> None:
    """Clear all registered scanners and checks.

    Intended for use in tests to reset state between test cases.
    """
    _scanners.clear()
    _checks.clear()
