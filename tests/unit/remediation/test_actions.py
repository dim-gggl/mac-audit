"""Tests for mac_audit.remediation.actions data structures.

Verifies that ActionStatus and RemediationAction behave correctly
with default values and state transitions.
"""

from mac_audit.remediation.actions import ActionStatus, RemediationAction


class TestActionStatus:
    """Tests for ActionStatus enum values."""

    def test_all_statuses_exist(self):
        """All expected status values are defined."""
        assert ActionStatus.PENDING.value == "pending"
        assert ActionStatus.SUCCESS.value == "success"
        assert ActionStatus.FAILED.value == "failed"
        assert ActionStatus.SKIPPED.value == "skipped"


class TestRemediationAction:
    """Tests for RemediationAction dataclass."""

    def test_default_values(self):
        """RemediationAction has correct defaults."""
        action = RemediationAction(
            check_id="test.check",
            title="Test action",
            command="echo test",
        )

        assert action.status == ActionStatus.PENDING
        assert action.output == ""
        assert action.requires_sudo is False
        assert action.backed_up_files == []

    def test_custom_values(self):
        """RemediationAction accepts all custom values."""
        action = RemediationAction(
            check_id="firewall.alf_status",
            title="Enable firewall",
            command="sudo defaults write ...",
            requires_sudo=True,
            status=ActionStatus.SUCCESS,
            output="done",
        )

        assert action.check_id == "firewall.alf_status"
        assert action.requires_sudo is True
        assert action.status == ActionStatus.SUCCESS
