"""SSH configuration and key permissions security check.

Verifies that the SSH directory and private keys have appropriately
restrictive permissions, checks for risky agent forwarding settings,
and inspects the authorized_keys file if present.
"""

import shlex
import stat
from pathlib import Path

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck


class SshConfigCheck(BaseCheck):
    """Check SSH directory permissions and configuration security.

    Misconfigured SSH permissions can allow other users to read
    private keys or inject authorized keys, completely compromising
    remote access security.
    """

    check_id = "privacy.ssh_config"
    name = "SSH Configuration"
    description = "Checks SSH directory permissions, key security, and agent forwarding"
    section = "privacy"
    requires_sudo = False

    # Expected permission modes
    _EXPECTED_DIR_MODE = 0o700
    _EXPECTED_KEY_MODE = 0o600
    _EXPECTED_AUTHORIZED_KEYS_MODE = 0o600

    # Common private key filenames
    _PRIVATE_KEY_NAMES: list[str] = [
        "id_rsa",
        "id_ed25519",
        "id_ecdsa",
        "id_dsa",
    ]

    def run(self) -> CheckResult:
        """Execute the SSH configuration security check.

        Returns:
            CheckResult with findings about SSH directory permissions,
            private key permissions, agent forwarding, and authorized
            keys configuration.
        """
        findings: list[Finding] = []
        ssh_dir = Path.home() / ".ssh"

        if not ssh_dir.is_dir():
            findings.append(Finding(
                check_id=self.check_id,
                title="No SSH directory found",
                status=Status.PASS,
                severity=Severity.INFO,
                description="The ~/.ssh directory does not exist. No SSH configuration to audit.",
            ))
            return CheckResult(
                check_id=self.check_id,
                check_name=self.name,
                section=self.section,
                findings=findings,
            )

        self._check_directory_permissions(ssh_dir, findings)
        self._check_private_key_permissions(ssh_dir, findings)
        self._check_agent_forwarding(ssh_dir, findings)
        self._check_authorized_keys(ssh_dir, findings)

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _check_directory_permissions(
        self,
        ssh_dir: Path,
        findings: list[Finding],
    ) -> None:
        """Verify that ~/.ssh has mode 700.

        Args:
            ssh_dir: Path to the .ssh directory.
            findings: List to append any discovered findings to.
        """
        try:
            dir_mode = stat.S_IMODE(ssh_dir.stat().st_mode)
        except OSError:
            return

        if dir_mode == self._EXPECTED_DIR_MODE:
            findings.append(Finding(
                check_id=self.check_id,
                title="SSH directory permissions are correct (700)",
                status=Status.PASS,
                severity=Severity.INFO,
                description="The ~/.ssh directory has the correct permissions (700).",
                details={"mode": oct(dir_mode)},
            ))
        else:
            findings.append(Finding(
                check_id=self.check_id,
                title=f"SSH directory permissions too open ({oct(dir_mode)})",
                status=Status.FAIL,
                severity=Severity.CRITICAL,
                description=(
                    f"The ~/.ssh directory has permissions {oct(dir_mode)} "
                    f"instead of the expected 0o700. Other users may be "
                    f"able to read SSH keys."
                ),
                details={"mode": oct(dir_mode), "expected": "0o700"},
                recommendation="Set ~/.ssh directory permissions to 700.",
                remediation_command="chmod 700 ~/.ssh",
            ))

    def _check_private_key_permissions(
        self,
        ssh_dir: Path,
        findings: list[Finding],
    ) -> None:
        """Verify that private key files have mode 600.

        Args:
            ssh_dir: Path to the .ssh directory.
            findings: List to append any discovered findings to.
        """
        found_keys = False

        for key_name in self._PRIVATE_KEY_NAMES:
            key_path = ssh_dir / key_name
            if not key_path.is_file():
                continue

            found_keys = True
            try:
                key_mode = stat.S_IMODE(key_path.stat().st_mode)
            except OSError:
                continue

            if key_mode == self._EXPECTED_KEY_MODE:
                findings.append(Finding(
                    check_id=self.check_id,
                    title=f"Private key {key_name} permissions correct (600)",
                    status=Status.PASS,
                    severity=Severity.INFO,
                    description=(
                        f"The private key ~/.ssh/{key_name} has the "
                        f"correct permissions (600)."
                    ),
                    details={"key": key_name, "mode": oct(key_mode)},
                ))
            else:
                findings.append(Finding(
                    check_id=self.check_id,
                    title=f"Private key {key_name} permissions too open ({oct(key_mode)})",
                    status=Status.FAIL,
                    severity=Severity.CRITICAL,
                    description=(
                        f"The private key ~/.ssh/{key_name} has permissions "
                        f"{oct(key_mode)} instead of the expected 0o600. "
                        f"Other users can read this key."
                    ),
                    details={
                        "key": key_name,
                        "mode": oct(key_mode),
                        "expected": "0o600",
                    },
                    recommendation=f"Set permissions on ~/.ssh/{key_name} to 600.",
                    remediation_command=f"chmod 600 {shlex.quote(str(key_path))}",
                ))

        # Also scan for any other private key files (custom names)
        self._check_custom_private_keys(ssh_dir, findings)

        if not found_keys:
            findings.append(Finding(
                check_id=self.check_id,
                title="No standard SSH private keys found",
                status=Status.PASS,
                severity=Severity.INFO,
                description="No standard SSH private key files were found in ~/.ssh.",
            ))

    def _check_custom_private_keys(
        self,
        ssh_dir: Path,
        findings: list[Finding],
    ) -> None:
        """Scan for non-standard private key files with loose permissions.

        Identifies private key files by checking for the PEM header
        marker in files that are not already covered by the standard
        key name check.

        Args:
            ssh_dir: Path to the .ssh directory.
            findings: List to append any discovered findings to.
        """
        standard_names = set(self._PRIVATE_KEY_NAMES)

        try:
            for child in ssh_dir.iterdir():
                if not child.is_file():
                    continue
                if child.name in standard_names:
                    continue
                if child.suffix in (".pub", ".known_hosts", ".config"):
                    continue

                # Check if this file looks like a private key
                try:
                    header = child.read_bytes()[:40]
                    if b"PRIVATE KEY" not in header:
                        continue
                except OSError:
                    continue

                key_mode = stat.S_IMODE(child.stat().st_mode)
                if key_mode != self._EXPECTED_KEY_MODE:
                    findings.append(Finding(
                        check_id=self.check_id,
                        title=f"Custom private key {child.name} permissions too open ({oct(key_mode)})",
                        status=Status.FAIL,
                        severity=Severity.CRITICAL,
                        description=(
                            f"The private key ~/.ssh/{child.name} has "
                            f"permissions {oct(key_mode)} instead of 0o600."
                        ),
                        details={
                            "key": child.name,
                            "mode": oct(key_mode),
                            "expected": "0o600",
                        },
                        recommendation=f"Set permissions on ~/.ssh/{child.name} to 600.",
                        remediation_command=f"chmod 600 {shlex.quote(str(child))}",
                    ))
        except OSError:
            pass

    def _check_agent_forwarding(
        self,
        ssh_dir: Path,
        findings: list[Finding],
    ) -> None:
        """Check if SSH agent forwarding is enabled in the config.

        Agent forwarding can be exploited by a compromised remote
        host to use the local SSH agent for further authentication.

        Args:
            ssh_dir: Path to the .ssh directory.
            findings: List to append any discovered findings to.
        """
        config_path = ssh_dir / "config"
        if not config_path.is_file():
            return

        try:
            content = config_path.read_text(encoding="utf-8", errors="ignore")
        except OSError:
            return

        forwarding_enabled = False
        for line in content.splitlines():
            stripped = line.strip().lower()
            if stripped.startswith("#"):
                continue
            if "forwardagent" in stripped and "yes" in stripped:
                forwarding_enabled = True
                break

        if forwarding_enabled:
            findings.append(Finding(
                check_id=self.check_id,
                title="SSH agent forwarding is enabled",
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description=(
                    "SSH agent forwarding is enabled in ~/.ssh/config. "
                    "A compromised remote host can use the forwarded agent "
                    "to authenticate as the local user to other servers."
                ),
                details={"config_file": str(config_path)},
                recommendation=(
                    "Disable ForwardAgent in ~/.ssh/config unless specifically "
                    "needed for a trusted host. Use ProxyJump instead."
                ),
            ))
        else:
            findings.append(Finding(
                check_id=self.check_id,
                title="SSH agent forwarding is not globally enabled",
                status=Status.PASS,
                severity=Severity.INFO,
                description="ForwardAgent is not globally enabled in ~/.ssh/config.",
            ))

    def _check_authorized_keys(
        self,
        ssh_dir: Path,
        findings: list[Finding],
    ) -> None:
        """Check the authorized_keys file for permissions and content.

        Args:
            ssh_dir: Path to the .ssh directory.
            findings: List to append any discovered findings to.
        """
        auth_keys = ssh_dir / "authorized_keys"
        if not auth_keys.is_file():
            return

        try:
            key_mode = stat.S_IMODE(auth_keys.stat().st_mode)
        except OSError:
            return

        if key_mode != self._EXPECTED_AUTHORIZED_KEYS_MODE:
            findings.append(Finding(
                check_id=self.check_id,
                title=f"authorized_keys permissions too open ({oct(key_mode)})",
                status=Status.FAIL,
                severity=Severity.HIGH,
                description=(
                    f"The ~/.ssh/authorized_keys file has permissions "
                    f"{oct(key_mode)} instead of the expected 0o600. "
                    f"Other users may be able to add authorized keys."
                ),
                details={"mode": oct(key_mode), "expected": "0o600"},
                recommendation="Set permissions on authorized_keys to 600.",
                remediation_command="chmod 600 ~/.ssh/authorized_keys",
            ))
        else:
            findings.append(Finding(
                check_id=self.check_id,
                title="authorized_keys permissions are correct (600)",
                status=Status.PASS,
                severity=Severity.INFO,
                description="The ~/.ssh/authorized_keys file has correct permissions.",
                details={"mode": oct(key_mode)},
            ))

        # Count entries for informational purposes
        try:
            content = auth_keys.read_text(encoding="utf-8", errors="ignore")
            key_count = sum(
                1 for line in content.splitlines()
                if line.strip() and not line.strip().startswith("#")
            )
            if key_count:
                findings.append(Finding(
                    check_id=self.check_id,
                    title=f"authorized_keys contains {key_count} key(s)",
                    status=Status.PASS,
                    severity=Severity.INFO,
                    description=(
                        f"Found {key_count} authorized public key(s). "
                        f"Review periodically to remove unused entries."
                    ),
                    details={"key_count": key_count},
                ))
        except OSError:
            pass
