"""Pre-flight safety checks and backup management.

Provides backup and rollback capabilities for configuration files
that will be modified during remediation, ensuring changes can be
reversed if something goes wrong.
"""

import shutil
from datetime import datetime, timezone
from pathlib import Path


class SafetyManager:
    """Manages configuration backups before remediation actions.

    Creates timestamped copies of configuration files before they
    are modified, and provides rollback capability to restore
    original state.

    Attributes:
        backup_dir: Directory where backup files are stored.
        backups: Mapping of original paths to their backup paths.
    """

    def __init__(self, backup_dir: str = "./mac-audit-backups") -> None:
        """Initialize the safety manager.

        Args:
            backup_dir: Directory path for storing backup files.
        """
        self.backup_dir = Path(backup_dir)
        self.backups: dict[str, Path] = {}

    def backup(self, filepath: str) -> Path:
        """Create a backup copy of a configuration file.

        Copies the file to the backup directory with a timestamped
        name. If the file does not exist, no backup is created.

        Args:
            filepath: Absolute path to the file to back up.

        Returns:
            Path to the created backup file, or the original path
            if the file does not exist.
        """
        source = Path(filepath)
        if not source.exists():
            return source

        self.backup_dir.mkdir(parents=True, exist_ok=True)
        timestamp = datetime.now(timezone.utc).strftime("%Y%m%d-%H%M%S")
        backup_name = f"{source.name}.{timestamp}.bak"
        backup_path = self.backup_dir / backup_name

        shutil.copy2(source, backup_path)
        self.backups[filepath] = backup_path

        return backup_path

    def rollback(self, filepath: str) -> bool:
        """Restore a file from its backup.

        Args:
            filepath: Original path of the file to restore.

        Returns:
            True if the rollback succeeded, False if no backup exists.
        """
        backup_path = self.backups.get(filepath)
        if not backup_path or not backup_path.exists():
            return False

        shutil.copy2(backup_path, filepath)
        return True

    def rollback_all(self) -> list[str]:
        """Restore all backed-up files to their original state.

        Returns:
            List of file paths that were successfully restored.
        """
        restored: list[str] = []
        for filepath in self.backups:
            if self.rollback(filepath):
                restored.append(filepath)
        return restored

    def cleanup(self) -> None:
        """Remove all backup files created during this session."""
        for backup_path in self.backups.values():
            if backup_path.exists():
                backup_path.unlink()
        self.backups.clear()
