"""Tests for mac_audit.reports.terminal terminal renderer.

Verifies that the TerminalRenderer can render a complete audit report
without crashing and that key information appears in the output.
"""

from io import StringIO

from rich.console import Console

from mac_audit.reports.terminal import TerminalRenderer
from mac_audit.ui.theme import AUDIT_THEME


class TestTerminalRenderer:
    """Tests for TerminalRenderer output validation."""

    def _capture_render(self, report) -> str:
        """Render a report and capture terminal output as a string.

        Args:
            report: The AuditReport to render.

        Returns:
            The captured terminal output text.
        """
        buffer = StringIO()
        console = Console(
            file=buffer,
            theme=AUDIT_THEME,
            force_terminal=True,
            width=120,
        )
        renderer = TerminalRenderer(report, console)
        renderer.render()
        return buffer.getvalue()

    def test_render_doesnt_crash(self, sample_report):
        """Rendering a complete report completes without exceptions."""
        output = self._capture_render(sample_report)
        assert output

    def test_render_shows_score(self, sample_report):
        """Rendered output contains the overall security score."""
        output = self._capture_render(sample_report)
        assert "75" in output

    def test_render_shows_hostname(self, sample_report):
        """Rendered output contains the machine hostname."""
        output = self._capture_render(sample_report)
        assert "test-mac.local" in output

    def test_render_shows_section_name(self, sample_report):
        """Rendered output contains section names."""
        output = self._capture_render(sample_report)
        assert "System Configuration" in output

    def test_render_shows_grade(self, sample_report):
        """Rendered output contains the letter grade for the score."""
        output = self._capture_render(sample_report)
        # Score 75 -> grade B
        assert "B" in output
