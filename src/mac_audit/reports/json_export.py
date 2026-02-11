"""JSON report exporter.

Serializes the complete audit report to a structured JSON file
that can be re-imported, compared across runs, or processed by
external tools.
"""

import dataclasses
import json
from datetime import datetime
from enum import Enum
from pathlib import Path

from mac_audit.core.models import AuditReport


class _ReportEncoder(json.JSONEncoder):
    """Custom JSON encoder for audit report dataclasses.

    Handles serialization of dataclasses, enums, datetime objects,
    and Path instances that appear in the report data tree.
    """

    def default(self, obj: object) -> object:
        """Encode non-standard types for JSON serialization.

        Args:
            obj: The object to encode.

        Returns:
            A JSON-serializable representation.
        """
        if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
            return dataclasses.asdict(obj)
        if isinstance(obj, Enum):
            return obj.value
        if isinstance(obj, datetime):
            return obj.isoformat()
        if isinstance(obj, Path):
            return str(obj)
        return super().default(obj)


class JsonExporter:
    """Exports an audit report to JSON format.

    Attributes:
        report: The audit report to serialize.
    """

    def __init__(self, report: AuditReport) -> None:
        """Initialize with the report to export.

        Args:
            report: Completed audit report.
        """
        self.report = report

    def export(self, output_dir: Path) -> Path:
        """Write the report as formatted JSON.

        Creates the output directory if it does not exist, then
        writes the full report as indented JSON with a timestamped
        filename.

        Args:
            output_dir: Directory to write the JSON file into.

        Returns:
            Path to the written JSON file.
        """
        output_dir.mkdir(parents=True, exist_ok=True)
        timestamp = self.report.timestamp.strftime("%Y%m%d-%H%M%S")
        filename = f"mac-audit-report-{timestamp}.json"
        filepath = output_dir / filename

        data = self._serialize()
        filepath.write_text(
            json.dumps(data, indent=2, cls=_ReportEncoder, ensure_ascii=False)
        )

        return filepath

    def _serialize(self) -> dict:
        """Convert the report dataclass tree to a JSON-serializable dict.

        Returns:
            The complete report as a nested dictionary.
        """
        return json.loads(
            json.dumps(
                dataclasses.asdict(self.report),
                cls=_ReportEncoder,
                ensure_ascii=False,
            )
        )
