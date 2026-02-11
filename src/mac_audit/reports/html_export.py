"""HTML report exporter.

Generates a standalone HTML report file with embedded CSS styling.
Uses Jinja2 templating to render the report with collapsible sections,
score visualizations, and print-friendly styling.
"""

import dataclasses
from datetime import datetime
from enum import Enum
from pathlib import Path

from jinja2 import Environment, PackageLoader, select_autoescape

from mac_audit.core.models import AuditReport
from mac_audit.core.scoring import score_to_grade
from mac_audit.ui.theme import COLORS, SEVERITY_COLORS, STATUS_COLORS, score_color


class HtmlExporter:
    """Exports an audit report to a standalone HTML file.

    Produces a self-contained HTML document with embedded CSS that
    mirrors the terminal color scheme. Features collapsible sections,
    score visualization, and responsive print styles.

    Attributes:
        report: The audit report to render.
        env: Jinja2 template environment.
    """

    def __init__(self, report: AuditReport) -> None:
        """Initialize with the report to export.

        Args:
            report: Completed audit report.
        """
        self.report = report
        self.env = Environment(
            loader=PackageLoader("mac_audit", "reports/templates"),
            autoescape=select_autoescape(["html"]),
        )

    def export(self, output_dir: Path) -> Path:
        """Render and write the HTML report.

        Creates the output directory if it does not exist, then
        renders the Jinja2 template with report data and writes
        the result as a timestamped HTML file.

        Args:
            output_dir: Directory to write the HTML file into.

        Returns:
            Path to the written HTML file.
        """
        output_dir.mkdir(parents=True, exist_ok=True)
        timestamp = self.report.timestamp.strftime("%Y%m%d-%H%M%S")
        filename = f"mac-audit-report-{timestamp}.html"
        filepath = output_dir / filename

        template = self.env.get_template("report.html")
        html_content = template.render(
            report=self.report,
            grade=score_to_grade(self.report.overall_score),
            score_color=score_color(self.report.overall_score),
            colors=COLORS,
            severity_colors=SEVERITY_COLORS,
            status_colors=STATUS_COLORS,
            score_color_fn=score_color,
            grade_fn=score_to_grade,
        )

        filepath.write_text(html_content, encoding="utf-8")
        return filepath
