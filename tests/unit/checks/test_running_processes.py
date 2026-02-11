"""Tests for mac_audit.checks.applications.running_processes check.

Verifies that RunningProcessesCheck correctly identifies suspicious
and unsigned processes from ps aux output.
"""

from mac_audit.checks.applications.running_processes import RunningProcessesCheck
from mac_audit.core.models import Status
from mac_audit.utils.command import CommandResult

_PS_CLEAN = (
    "USER  PID %CPU %MEM VSZ RSS TT STAT STARTED TIME COMMAND\n"
    "root    1  0.0  0.1 000000 00000 ??  Ss   Mon01AM  0:00.00 /sbin/launchd\n"
    "user  500  0.0  0.5 000000 00000 ??  S    Mon01AM  0:01.00 /System/Library/Frameworks/AppKit\n"
)

_PS_SUSPICIOUS = (
    "USER  PID %CPU %MEM VSZ RSS TT STAT STARTED TIME COMMAND\n"
    "root    1  0.0  0.1 000000 00000 ??  Ss   Mon01AM  0:00.00 /sbin/launchd\n"
    "user  999  5.0  2.0 000000 00000 ??  R    Mon01AM  9:99.00 /tmp/xmrig --coin=btc\n"
)


class TestRunningProcessesCheck:
    """Tests for RunningProcessesCheck with mocked command output."""

    def test_clean_processes_returns_pass(self, mocker):
        """Only system processes produces a PASS finding."""
        mocker.patch(
            "mac_audit.checks.applications.running_processes.run_command",
            return_value=CommandResult(
                success=True, stdout=_PS_CLEAN, stderr="", return_code=0,
            ),
        )
        check = RunningProcessesCheck()
        result = check.run()

        assert not result.error
        pass_findings = [f for f in result.findings if f.status == Status.PASS]
        assert len(pass_findings) >= 1

    def test_suspicious_process_returns_fail(self, mocker):
        """Suspicious process name produces FAIL findings."""
        mocker.patch(
            "mac_audit.checks.applications.running_processes.run_command",
            side_effect=[
                CommandResult(success=True, stdout=_PS_SUSPICIOUS, stderr="", return_code=0),
                CommandResult(success=False, stdout="", stderr="not signed", return_code=1),
            ],
        )
        check = RunningProcessesCheck()
        result = check.run()

        assert not result.error
        fail_findings = [f for f in result.findings if f.status == Status.FAIL]
        assert len(fail_findings) >= 1

    def test_command_failure_returns_error(self, mocker):
        """ps aux failure produces an error."""
        mocker.patch(
            "mac_audit.checks.applications.running_processes.run_command",
            return_value=CommandResult(
                success=False, stdout="", stderr="error", return_code=1,
            ),
        )
        check = RunningProcessesCheck()
        result = check.run()

        assert result.error

    def test_check_metadata(self):
        """RunningProcessesCheck class attributes are correctly set."""
        assert RunningProcessesCheck.check_id == "applications.running_processes"
        assert RunningProcessesCheck.section == "applications"
