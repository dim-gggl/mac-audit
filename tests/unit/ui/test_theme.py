"""Tests for mac_audit.ui.theme module.

Verifies that the theme constants, score_color function, and
configure_rich_click function behave correctly.
"""

from mac_audit.ui.theme import (
    AUDIT_THEME,
    COLORS,
    SEVERITY_COLORS,
    STATUS_COLORS,
    STATUS_ICONS,
    configure_rich_click,
    score_color,
)


class TestColors:
    """Tests for color constant dictionaries."""

    def test_colors_has_required_keys(self):
        """COLORS dict contains all required theme keys."""
        required = {
            "primary", "secondary", "success", "warning",
            "danger", "info", "muted", "text",
        }
        assert required.issubset(set(COLORS.keys()))

    def test_severity_colors_has_all_levels(self):
        """SEVERITY_COLORS covers all severity levels."""
        expected = {"critical", "high", "medium", "low", "info"}
        assert set(SEVERITY_COLORS.keys()) == expected

    def test_status_colors_has_all_statuses(self):
        """STATUS_COLORS covers all check statuses."""
        expected = {"pass", "fail", "warning", "error", "skipped"}
        assert set(STATUS_COLORS.keys()) == expected

    def test_status_icons_has_all_statuses(self):
        """STATUS_ICONS covers all check statuses."""
        expected = {"pass", "fail", "warning", "error", "skipped"}
        assert set(STATUS_ICONS.keys()) == expected


class TestScoreColor:
    """Tests for the score_color function."""

    def test_excellent_score(self):
        """Score 95+ returns excellent color."""
        assert score_color(100) == COLORS["score_excellent"]
        assert score_color(95) == COLORS["score_excellent"]

    def test_good_score(self):
        """Score 85-94 returns good color."""
        assert score_color(90) == COLORS["score_good"]

    def test_moderate_score(self):
        """Score 55-84 returns moderate color."""
        assert score_color(70) == COLORS["score_moderate"]

    def test_poor_score(self):
        """Score 40-54 returns poor color."""
        assert score_color(45) == COLORS["score_poor"]

    def test_critical_score(self):
        """Score below 40 returns critical color."""
        assert score_color(20) == COLORS["score_critical"]


class TestConfigureRichClick:
    """Tests for configure_rich_click function."""

    def test_configure_does_not_raise(self):
        """configure_rich_click runs without error."""
        configure_rich_click()


class TestAuditTheme:
    """Tests for the AUDIT_THEME Rich Theme instance."""

    def test_theme_has_styles(self):
        """AUDIT_THEME defines expected style names."""
        assert AUDIT_THEME.styles
