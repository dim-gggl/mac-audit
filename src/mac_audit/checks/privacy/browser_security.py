"""Safari browser security preferences check.

Verifies that Safari is configured with secure defaults for
password autofill, tracking protection, and fraud warnings
using macOS defaults read commands.
"""

from mac_audit.core.models import CheckResult, Finding, Severity, Status
from mac_audit.scanners.base import BaseCheck
from mac_audit.utils.command import run_command


class BrowserSecurityCheck(BaseCheck):
    """Check Safari browser security and privacy preferences.

    Safari is the default macOS browser and its security settings
    affect overall system safety. This check verifies key privacy
    and security preferences are correctly configured.
    """

    check_id = "privacy.browser_security"
    name = "Browser Security"
    description = "Checks Safari security and privacy preferences"
    section = "privacy"
    requires_sudo = False

    _SAFARI_DOMAIN = "com.apple.Safari"

    def run(self) -> CheckResult:
        """Execute the Safari browser security check.

        Reads Safari preferences to verify autofill, tracking
        protection, and fraud warning settings.

        Returns:
            CheckResult with findings for each Safari security
            preference examined.
        """
        findings: list[Finding] = []

        self._check_autofill_passwords(findings)
        self._check_do_not_track(findings)
        self._check_fraud_warnings(findings)

        return CheckResult(
            check_id=self.check_id,
            check_name=self.name,
            section=self.section,
            findings=findings,
        )

    def _check_autofill_passwords(self, findings: list[Finding]) -> None:
        """Check if Safari password autofill is enabled.

        Password autofill can be a security risk if the system is
        accessed by unauthorized users, as it exposes saved passwords
        without additional authentication.

        Args:
            findings: List to append any discovered findings to.
        """
        result = run_command([
            "defaults", "read",
            self._SAFARI_DOMAIN, "AutoFillPasswords",
        ])

        if not result.success:
            findings.append(Finding(
                check_id=self.check_id,
                title="Could not read Safari AutoFillPasswords setting",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    "Safari AutoFillPasswords preference could not be read. "
                    "This may indicate Safari has not been configured or the "
                    "default (disabled) is in use."
                ),
                details={"stderr": result.stderr},
            ))
            return

        autofill_enabled = result.stdout.strip() == "1"

        if autofill_enabled:
            findings.append(Finding(
                check_id=self.check_id,
                title="Safari password autofill is enabled",
                status=Status.WARNING,
                severity=Severity.MEDIUM,
                description=(
                    "Safari is configured to automatically fill passwords. "
                    "This could expose saved credentials if the system is "
                    "accessed by an unauthorized user."
                ),
                details={"AutoFillPasswords": True},
                recommendation=(
                    "Disable password autofill in Safari Preferences > "
                    "AutoFill, or use a dedicated password manager."
                ),
                remediation_command=(
                    "defaults write com.apple.Safari "
                    "AutoFillPasswords -bool false"
                ),
            ))
        else:
            findings.append(Finding(
                check_id=self.check_id,
                title="Safari password autofill is disabled",
                status=Status.PASS,
                severity=Severity.INFO,
                description="Safari password autofill is disabled.",
                details={"AutoFillPasswords": False},
            ))

    def _check_do_not_track(self, findings: list[Finding]) -> None:
        """Check if Safari sends the Do Not Track HTTP header.

        The Do Not Track header signals to websites that the user
        does not wish to be tracked across sites.

        Args:
            findings: List to append any discovered findings to.
        """
        result = run_command([
            "defaults", "read",
            self._SAFARI_DOMAIN, "SendDoNotTrackHTTPHeader",
        ])

        if not result.success:
            findings.append(Finding(
                check_id=self.check_id,
                title="Do Not Track header status unknown",
                status=Status.WARNING,
                severity=Severity.LOW,
                description=(
                    "Could not determine if Safari sends the Do Not Track "
                    "header. The setting may not have been configured."
                ),
                details={"stderr": result.stderr},
                recommendation=(
                    "Enable the Do Not Track header in Safari Preferences > "
                    "Privacy."
                ),
            ))
            return

        dnt_enabled = result.stdout.strip() == "1"

        if dnt_enabled:
            findings.append(Finding(
                check_id=self.check_id,
                title="Safari Do Not Track header is enabled",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    "Safari is configured to send the Do Not Track HTTP "
                    "header, requesting websites not to track browsing."
                ),
                details={"SendDoNotTrackHTTPHeader": True},
            ))
        else:
            findings.append(Finding(
                check_id=self.check_id,
                title="Safari Do Not Track header is disabled",
                status=Status.WARNING,
                severity=Severity.LOW,
                description=(
                    "Safari is not sending the Do Not Track header. "
                    "Websites may track browsing behavior across sites."
                ),
                details={"SendDoNotTrackHTTPHeader": False},
                recommendation=(
                    "Enable the Do Not Track header in Safari Preferences > "
                    "Privacy."
                ),
                remediation_command=(
                    "defaults write com.apple.Safari "
                    "SendDoNotTrackHTTPHeader -bool true"
                ),
            ))

    def _check_fraud_warnings(self, findings: list[Finding]) -> None:
        """Check if Safari fraudulent website warnings are enabled.

        Safari can warn users when visiting known phishing or
        fraudulent websites, providing an important layer of
        protection against social engineering attacks.

        Args:
            findings: List to append any discovered findings to.
        """
        result = run_command([
            "defaults", "read",
            self._SAFARI_DOMAIN, "WarnAboutFraudulentWebsites",
        ])

        if not result.success:
            findings.append(Finding(
                check_id=self.check_id,
                title="Fraud warnings status unknown (likely default enabled)",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    "Could not read Safari fraud warning setting. "
                    "The default behavior is to show warnings, which "
                    "is likely in effect."
                ),
                details={"stderr": result.stderr},
            ))
            return

        fraud_warnings_enabled = result.stdout.strip() == "1"

        if fraud_warnings_enabled:
            findings.append(Finding(
                check_id=self.check_id,
                title="Safari fraudulent website warnings are enabled",
                status=Status.PASS,
                severity=Severity.INFO,
                description=(
                    "Safari is configured to warn about known fraudulent "
                    "and phishing websites."
                ),
                details={"WarnAboutFraudulentWebsites": True},
            ))
        else:
            findings.append(Finding(
                check_id=self.check_id,
                title="Safari fraudulent website warnings are DISABLED",
                status=Status.FAIL,
                severity=Severity.HIGH,
                description=(
                    "Safari fraudulent website warnings are disabled. "
                    "The browser will not warn about known phishing "
                    "or malicious websites."
                ),
                details={"WarnAboutFraudulentWebsites": False},
                recommendation=(
                    "Enable fraudulent website warnings in Safari "
                    "Preferences > Security."
                ),
                remediation_command=(
                    "defaults write com.apple.Safari "
                    "WarnAboutFraudulentWebsites -bool true"
                ),
            ))
