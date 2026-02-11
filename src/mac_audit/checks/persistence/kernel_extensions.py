"""Kernel and system extensions persistence check.

Enumerates both modern system extensions and legacy kernel
extensions (kexts) to identify third-party extensions that
could affect system stability or security.
"""

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command

_APPLE_TEAM_IDS = ("com.apple.",)


class KernelExtensionsCheck(BaseCheck):
    """Check for third-party kernel and system extensions.

    System extensions (modern) and kernel extensions (legacy) run
    with high privileges and can deeply modify system behavior.
    Third-party or unknown extensions should be reviewed to ensure
    they are from trusted vendors.
    """

    check_id = "persistence.kernel_extensions"
    name = "Kernel & System Extensions"
    description = "Reports third-party kernel and system extensions"
    section = "persistence"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the kernel and system extensions check.

        Returns:
            CheckResult with findings summarizing third-party
            system and kernel extensions.
        """
        findings: list[Finding] = []

        self._check_system_extensions(findings)
        self._check_legacy_kexts(findings)

        if not findings:
            findings.append(Finding(
                check_id=self.check_id,
                title="No third-party extensions found",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    "No third-party system or kernel extensions "
                    "are installed."
                ),
            ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _check_system_extensions(self, findings: list[Finding]) -> None:
        """Enumerate installed system extensions.

        Args:
            findings: Accumulator list to append findings to.
        """
        result = run_command(["systemextensionsctl", "list"])

        if not result.success:
            return

        third_party = self._parse_system_extensions(result.stdout)

        if not third_party:
            return

        ext_names = [ext["identifier"] for ext in third_party]
        findings.append(Finding(
            check_id=self.check_id,
            title=(
                f"{len(third_party)} third-party system extension(s) found"
            ),
            status=Status.PASS,
            severity=Severity.INFO,
            description=(
                "Third-party system extensions are installed. These "
                "operate with elevated privileges and should be from "
                "trusted vendors."
            ),
            details={
                "extension_type": "system_extension",
                "count": len(third_party),
                "extensions": third_party,
                "extension_names": ext_names,
            },
            recommendation=(
                "Review installed system extensions and remove any "
                "that are unrecognized or no longer needed."
            ),
        ))

    def _check_legacy_kexts(self, findings: list[Finding]) -> None:
        """Enumerate loaded legacy kernel extensions.

        Args:
            findings: Accumulator list to append findings to.
        """
        result = run_command(["kextstat"])

        if not result.success:
            return

        third_party = self._parse_kextstat(result.stdout)

        if not third_party:
            return

        kext_names = [k["identifier"] for k in third_party]
        findings.append(Finding(
            check_id=self.check_id,
            title=(
                f"{len(third_party)} third-party kernel extension(s) loaded"
            ),
            status=Status.WARNING,
            severity=Severity.MEDIUM,
            description=(
                "Legacy kernel extensions (kexts) are loaded. Apple has "
                "deprecated kexts in favor of system extensions. "
                "Third-party kexts run in kernel space and pose a "
                "higher security risk."
            ),
            details={
                "extension_type": "kernel_extension",
                "count": len(third_party),
                "kexts": third_party,
                "kext_names": kext_names,
            },
            recommendation=(
                "Contact the vendor for system extension replacements "
                "for any legacy kexts, or remove them if no longer needed."
            ),
        ))

    def _parse_system_extensions(
        self, output: str,
    ) -> list[dict]:
        """Parse systemextensionsctl output for third-party extensions.

        Args:
            output: Raw stdout from systemextensionsctl list.

        Returns:
            List of dicts with identifier and team info for
            non-Apple extensions.
        """
        extensions: list[dict] = []

        for line in output.splitlines():
            line = line.strip()
            if not line or line.startswith("---") or line.startswith("*"):
                continue

            parts = line.split()
            if len(parts) < 2:
                continue

            identifier = ""
            for part in parts:
                if "." in part and not part.startswith("("):
                    identifier = part
                    break

            if not identifier:
                continue

            if any(identifier.startswith(p) for p in _APPLE_TEAM_IDS):
                continue

            extensions.append({
                "identifier": identifier,
                "raw_line": line,
            })

        return extensions

    def _parse_kextstat(self, output: str) -> list[dict]:
        """Parse kextstat output for third-party kernel extensions.

        Args:
            output: Raw stdout from kextstat.

        Returns:
            List of dicts with identifier and version for
            non-Apple kexts.
        """
        kexts: list[dict] = []

        for line in output.splitlines():
            line = line.strip()
            if not line or line.startswith("Index"):
                continue

            parts = line.split()
            if len(parts) < 6:
                continue

            identifier = parts[5] if len(parts) > 5 else ""
            version = parts[6] if len(parts) > 6 else ""

            # Strip parentheses from version
            version = version.strip("()")

            if not identifier:
                continue

            if any(identifier.startswith(p) for p in _APPLE_TEAM_IDS):
                continue

            kexts.append({
                "identifier": identifier,
                "version": version,
                "raw_line": line,
            })

        return kexts
