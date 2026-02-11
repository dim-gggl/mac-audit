"""Firmware security and secure boot status check.

Verifies the hardware security configuration including secure boot
policy and whether the system uses a T2 security chip or Apple
Silicon with hardware-level protections.
"""

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command
from mac_audit.utils.platform import is_apple_silicon


class FirmwareSecurityCheck(BaseCheck):
    """Check firmware security and secure boot configuration.

    Modern Macs use either the T2 chip (Intel) or Apple Silicon's
    Secure Enclave to enforce boot security. This check verifies
    that the hardware security is properly configured.
    """

    check_id = "system.firmware_security"
    name = "Firmware Security"
    description = "Checks secure boot and hardware security configuration"
    section = "system"
    requires_sudo = False

    def run(self) -> CheckResult:
        """Execute the firmware security check.

        Returns:
            CheckResult with findings about secure boot status
            and hardware security level.
        """
        findings: list[Finding] = []

        if is_apple_silicon():
            self._check_apple_silicon_security(findings)
        else:
            self._check_intel_security(findings)

        if not findings:
            findings.append(Finding(
                check_id=self.check_id,
                title="Unable to determine firmware security status",
                status=Status.WARNING,
                severity=Severity.LOW,
                description="Could not retrieve hardware security information.",
            ))

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _check_apple_silicon_security(self, findings: list[Finding]) -> None:
        """Check security policy on Apple Silicon Macs.

        Args:
            findings: List to append findings to.
        """
        result = run_command([
            "system_profiler", "SPiBridgeDataType", "-json",
        ])

        # Apple Silicon always has secure boot, but policy can be reduced
        boot_result = run_command(["bputil", "-d"])

        if boot_result.success:
            output = boot_result.stdout.lower()
            if "full security" in output:
                findings.append(Finding(
                    check_id=self.check_id,
                    title="Apple Silicon: Full Security mode",
                    status=Status.PASS,
                    severity=Severity.INFO,
                    description=(
                        "The system is running in Full Security mode with "
                        "the highest level of boot protection."
                    ),
                    details={"platform": "apple_silicon", "mode": "full"},
                ))
            elif "reduced security" in output:
                findings.append(Finding(
                    check_id=self.check_id,
                    title="Apple Silicon: Reduced Security mode",
                    status=Status.WARNING,
                    severity=Severity.MEDIUM,
                    description=(
                        "The system is running in Reduced Security mode, "
                        "allowing kernel extensions or older macOS versions."
                    ),
                    details={"platform": "apple_silicon", "mode": "reduced"},
                    recommendation="Set security policy to Full Security in Recovery Mode.",
                ))
            elif "permissive security" in output:
                findings.append(Finding(
                    check_id=self.check_id,
                    title="Apple Silicon: Permissive Security mode",
                    status=Status.FAIL,
                    severity=Severity.HIGH,
                    description=(
                        "The system is running in Permissive Security mode, "
                        "which disables most boot protections."
                    ),
                    details={"platform": "apple_silicon", "mode": "permissive"},
                    recommendation="Restore Full Security mode via Recovery Mode.",
                ))
        else:
            # Fallback: Apple Silicon inherently has secure boot
            findings.append(Finding(
                check_id=self.check_id,
                title="Apple Silicon hardware security present",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    "This Apple Silicon Mac has hardware-level security "
                    "via the Secure Enclave."
                ),
                details={"platform": "apple_silicon"},
            ))

    def _check_intel_security(self, findings: list[Finding]) -> None:
        """Check T2 chip and secure boot on Intel Macs.

        Args:
            findings: List to append findings to.
        """
        result = run_command([
            "system_profiler", "SPiBridgeDataType",
        ])

        if result.success and "T2" in result.stdout:
            findings.append(Finding(
                check_id=self.check_id,
                title="T2 Security Chip detected",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    "This Mac has a T2 Security Chip providing hardware-level "
                    "secure boot and encryption support."
                ),
                details={"platform": "intel", "t2": True},
            ))
        elif result.success:
            findings.append(Finding(
                check_id=self.check_id,
                title="No T2 Security Chip detected",
                status=Status.WARNING,
                severity=Severity.LOW,
                description=(
                    "This Intel Mac does not have a T2 Security Chip. "
                    "Hardware-level boot security is not available."
                ),
                details={"platform": "intel", "t2": False},
                recommendation=(
                    "Consider upgrading to a Mac with hardware security "
                    "features (T2 or Apple Silicon)."
                ),
            ))
