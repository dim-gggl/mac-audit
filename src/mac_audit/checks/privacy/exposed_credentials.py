"""Exposed credential files detection check.

Scans common directories in the user's home folder for credential
files that may leak secrets, such as .env files, AWS credentials,
.netrc, npm tokens, and PyPI configuration files.
"""

import shlex
from pathlib import Path

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck


class ExposedCredentialsCheck(BaseCheck):
    """Check for exposed credential files in common locations.

    Credential files left in home directories or project folders
    can be accidentally committed to version control or read by
    other local users, leading to secret leakage.
    """

    check_id = "privacy.exposed_credentials"
    name = "Exposed Credentials"
    description = "Scans for exposed credential files in common directories"
    section = "privacy"
    requires_sudo = False

    # Credential file names to search for in the home directory root
    _HOME_CREDENTIAL_FILES: list[str] = [
        ".netrc",
        ".pypirc",
    ]

    # Credential directories/files within hidden config folders
    _HOME_CREDENTIAL_PATHS: list[str] = [
        ".aws/credentials",
        ".aws/config",
    ]

    # Patterns indicating tokens inside config files
    _TOKEN_FILES: dict[str, list[str]] = {
        ".npmrc": ["//registry.", "_authToken", "_auth="],
    }

    # Directories to scan for .env files (relative to home)
    _PROJECT_DIRS: list[str] = [
        "Projects",
        "Developer",
        "Development",
        "Sites",
        "Code",
        "repos",
        "src",
        "workspace",
    ]

    # Maximum depth when scanning for .env files in project directories
    _MAX_SCAN_DEPTH = 3

    def run(self) -> CheckResult:
        """Execute the exposed credentials check.

        Scans the home directory for well-known credential files
        and project directories for .env files.

        Returns:
            CheckResult with FAIL findings for each discovered
            credential file, or PASS if none are found.
        """
        findings: list[Finding] = []
        home = Path.home()

        self._check_home_credential_files(home, findings)
        self._check_home_credential_paths(home, findings)
        self._check_token_files(home, findings)
        self._check_env_files(home, findings)

        if not findings:
            findings.append(Finding(
                check_id=self.check_id,
                title="No exposed credential files found",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    "No common credential files were found in the home "
                    "directory or typical project directories."
                ),
            ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _check_home_credential_files(
        self,
        home: Path,
        findings: list[Finding],
    ) -> None:
        """Check for credential files directly in the home directory.

        Args:
            home: Path to the user's home directory.
            findings: List to append any discovered findings to.
        """
        for filename in self._HOME_CREDENTIAL_FILES:
            filepath = home / filename
            if filepath.is_file():
                findings.append(Finding(
                    check_id=self.check_id,
                    title=f"Credential file found: ~/{filename}",
                    status=Status.FAIL,
                    severity=Severity.HIGH,
                    description=(
                        f"The file ~/{filename} contains authentication "
                        f"credentials that could be exposed."
                    ),
                    details={"path": str(filepath)},
                    recommendation=(
                        f"Review ~/{filename} and remove it if no longer "
                        f"needed, or restrict its permissions to 600."
                    ),
                    remediation_command=f"chmod 600 {shlex.quote(str(filepath))}",
                ))

    def _check_home_credential_paths(
        self,
        home: Path,
        findings: list[Finding],
    ) -> None:
        """Check for credential files in hidden config directories.

        Args:
            home: Path to the user's home directory.
            findings: List to append any discovered findings to.
        """
        for rel_path in self._HOME_CREDENTIAL_PATHS:
            filepath = home / rel_path
            if filepath.is_file():
                findings.append(Finding(
                    check_id=self.check_id,
                    title=f"Credential file found: ~/{rel_path}",
                    status=Status.FAIL,
                    severity=Severity.HIGH,
                    description=(
                        f"The file ~/{rel_path} contains authentication "
                        f"credentials that could be exposed to other "
                        f"processes or users."
                    ),
                    details={"path": str(filepath)},
                    recommendation=(
                        f"Ensure ~/{rel_path} has restricted permissions "
                        f"(600) and is not world-readable."
                    ),
                    remediation_command=f"chmod 600 {shlex.quote(str(filepath))}",
                ))

    def _check_token_files(
        self,
        home: Path,
        findings: list[Finding],
    ) -> None:
        """Check config files that may contain authentication tokens.

        Reads specific config files and searches for known token
        indicators to determine if secrets are embedded.

        Args:
            home: Path to the user's home directory.
            findings: List to append any discovered findings to.
        """
        for filename, indicators in self._TOKEN_FILES.items():
            filepath = home / filename
            if not filepath.is_file():
                continue

            try:
                content = filepath.read_text(encoding="utf-8", errors="ignore")
            except OSError:
                continue

            has_token = any(indicator in content for indicator in indicators)
            if has_token:
                findings.append(Finding(
                    check_id=self.check_id,
                    title=f"Token found in ~/{filename}",
                    status=Status.FAIL,
                    severity=Severity.HIGH,
                    description=(
                        f"The file ~/{filename} appears to contain "
                        f"authentication tokens or registry credentials."
                    ),
                    details={"path": str(filepath)},
                    recommendation=(
                        f"Remove tokens from ~/{filename} and use a "
                        f"credential manager or environment variables instead."
                    ),
                ))

    def _check_env_files(
        self,
        home: Path,
        findings: list[Finding],
    ) -> None:
        """Scan project directories for .env files containing secrets.

        Args:
            home: Path to the user's home directory.
            findings: List to append any discovered findings to.
        """
        for dir_name in self._PROJECT_DIRS:
            project_dir = home / dir_name
            if not project_dir.is_dir():
                continue

            try:
                for env_file in self._find_env_files(project_dir):
                    rel_path = env_file.relative_to(home)
                    findings.append(Finding(
                        check_id=self.check_id,
                        title=f".env file found: ~/{rel_path}",
                        status=Status.FAIL,
                        severity=Severity.MEDIUM,
                        description=(
                            f"An environment file was found at ~/{rel_path}. "
                            f"These files often contain API keys, database "
                            f"passwords, and other secrets."
                        ),
                        details={"path": str(env_file)},
                        recommendation=(
                            "Ensure .env files are listed in .gitignore and "
                            "not committed to version control."
                        ),
                    ))
            except (OSError, PermissionError):
                continue

    def _find_env_files(self, directory: Path) -> list[Path]:
        """Find .env files within a directory up to the configured depth.

        Args:
            directory: Root directory to search from.

        Returns:
            Sorted list of discovered .env file paths.
        """
        env_files: list[Path] = []
        try:
            for match in directory.rglob(".env"):
                relative = match.relative_to(directory)
                if len(relative.parts) <= self._MAX_SCAN_DEPTH and match.is_file():
                    env_files.append(match)

            for match in directory.rglob(".env.*"):
                relative = match.relative_to(directory)
                if len(relative.parts) <= self._MAX_SCAN_DEPTH and match.is_file():
                    # Skip example files
                    if match.suffix not in (".example", ".sample", ".template"):
                        env_files.append(match)
        except (OSError, PermissionError):
            pass

        return sorted(set(env_files))
