"""Sensitive file and directory permissions check.

Verifies that security-critical files and directories in the
user's home folder have appropriately restrictive permissions,
preventing unauthorized access to private data.
"""

import shlex
from pathlib import Path

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.fs import get_owner, get_permission_string, is_world_readable


class SensitiveFilesCheck(BaseCheck):
    """Check permissions on sensitive files and directories.

    World-readable sensitive directories expose private keys,
    credentials, and personal documents to all local users,
    which is a significant security and privacy risk.
    """

    check_id = "privacy.sensitive_files"
    name = "Sensitive File Permissions"
    description = "Checks permissions on sensitive files and directories in home"
    section = "privacy"
    requires_sudo = False

    # Sensitive directories relative to home, with expected max permissions
    _SENSITIVE_DIRS: list[dict[str, str]] = [
        {
            "path": ".ssh",
            "label": "SSH configuration",
            "expected_mode": "0o700",
        },
        {
            "path": ".gnupg",
            "label": "GnuPG configuration",
            "expected_mode": "0o700",
        },
        {
            "path": ".aws",
            "label": "AWS credentials",
            "expected_mode": "0o700",
        },
        {
            "path": "Documents",
            "label": "Documents folder",
            "expected_mode": "0o700",
        },
        {
            "path": ".config",
            "label": "Application configuration",
            "expected_mode": "0o700",
        },
    ]

    def run(self) -> CheckResult:
        """Execute the sensitive file permissions check.

        Iterates over known sensitive directories and files in the
        home folder, checking each for world-readable permissions.

        Returns:
            CheckResult with FAIL findings for world-readable
            sensitive paths, or PASS if all are properly protected.
        """
        findings: list[Finding] = []
        home = Path.home()

        for entry in self._SENSITIVE_DIRS:
            target = home / entry["path"]
            if not target.exists():
                continue

            self._check_path_permissions(
                target,
                entry["path"],
                entry["label"],
                entry["expected_mode"],
                findings,
            )

            # For directories, also check immediate children
            if target.is_dir():
                self._check_children_permissions(
                    target,
                    entry["path"],
                    entry["label"],
                    findings,
                )

        if not findings:
            findings.append(Finding(
                check_id=self.check_id,
                title="All sensitive paths have proper permissions",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    "All checked sensitive directories and files have "
                    "appropriately restrictive permissions."
                ),
            ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _check_path_permissions(
        self,
        target: Path,
        rel_path: str,
        label: str,
        expected_mode: str,
        findings: list[Finding],
    ) -> None:
        """Check whether a specific path is world-readable.

        Args:
            target: Absolute path to the file or directory.
            rel_path: Relative path from home for display.
            label: Human-readable label describing the path.
            expected_mode: Expected permission mode string for display.
            findings: List to append any discovered findings to.
        """
        if not is_world_readable(target):
            findings.append(Finding(
                check_id=self.check_id,
                title=f"~/{rel_path} is properly protected",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    f"The {label} directory ~/{rel_path} is not "
                    f"world-readable."
                ),
                details={
                    "path": str(target),
                    "permissions": get_permission_string(target),
                    "owner": get_owner(target),
                },
            ))
            return

        permission_str = get_permission_string(target)
        owner = get_owner(target)

        findings.append(Finding(
            check_id=self.check_id,
            title=f"~/{rel_path} is world-readable ({permission_str})",
            status=Status.FAIL,
            severity=Severity.HIGH,
            description=(
                f"The {label} directory ~/{rel_path} has permissions "
                f"{permission_str}, making it readable by all users. "
                f"This exposes potentially sensitive data."
            ),
            details={
                "path": str(target),
                "permissions": permission_str,
                "expected_mode": expected_mode,
                "owner": owner,
            },
            recommendation=(
                f"Restrict permissions on ~/{rel_path} to "
                f"{expected_mode} to prevent unauthorized access."
            ),
            remediation_command=f"chmod {expected_mode.replace('0o', '')} {shlex.quote(str(target))}",
        ))

    def _check_children_permissions(
        self,
        directory: Path,
        parent_rel_path: str,
        parent_label: str,
        findings: list[Finding],
    ) -> None:
        """Check immediate children of a sensitive directory for exposure.

        Only checks files directly within the directory (depth 1)
        to avoid excessive scan times.

        Args:
            directory: Absolute path to the parent directory.
            parent_rel_path: Relative path of parent from home.
            parent_label: Human-readable label for the parent.
            findings: List to append any discovered findings to.
        """
        try:
            children = list(directory.iterdir())
        except (OSError, PermissionError):
            return

        for child in children:
            if child.name.startswith(".") and child.is_dir():
                continue

            if not is_world_readable(child):
                continue

            child_rel = f"{parent_rel_path}/{child.name}"
            permission_str = get_permission_string(child)

            findings.append(Finding(
                check_id=self.check_id,
                title=f"~/{child_rel} is world-readable ({permission_str})",
                status=Status.FAIL,
                severity=Severity.MEDIUM,
                description=(
                    f"The file ~/{child_rel} within {parent_label} has "
                    f"permissions {permission_str}, making it readable "
                    f"by all local users."
                ),
                details={
                    "path": str(child),
                    "permissions": permission_str,
                    "owner": get_owner(child),
                },
                recommendation=f"Restrict permissions on ~/{child_rel} to prevent unauthorized access.",
                remediation_command=f"chmod 600 {shlex.quote(str(child))}",
            ))
