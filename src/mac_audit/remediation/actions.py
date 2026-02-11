"""Individual remediation action implementations.

Defines the data structure for remediation actions and tracks
their execution outcomes.
"""

import dataclasses
import enum


class ActionStatus(enum.Enum):
    """Status of a remediation action execution.

    Attributes:
        PENDING: Not yet executed.
        SUCCESS: Successfully applied.
        FAILED: Execution failed.
        SKIPPED: Skipped by user or due to missing prerequisites.
    """

    PENDING = "pending"
    SUCCESS = "success"
    FAILED = "failed"
    SKIPPED = "skipped"


@dataclasses.dataclass
class RemediationAction:
    """Represents a single remediation action and its outcome.

    Attributes:
        check_id: The check ID that produced the finding to remediate.
        title: Human-readable title of the remediation.
        command: Shell command to execute.
        requires_sudo: Whether the command needs elevated privileges.
        status: Current execution status.
        output: Command output or error message after execution.
        backed_up_files: Files that were backed up before this action.
    """

    check_id: str
    title: str
    command: str
    requires_sudo: bool = False
    status: ActionStatus = ActionStatus.PENDING
    output: str = ""
    backed_up_files: list[str] = dataclasses.field(default_factory=list)
