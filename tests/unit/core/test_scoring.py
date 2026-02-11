"""Tests for mac_audit.core.scoring module.

Verifies the security scoring engine computes correct section scores,
overall weighted scores, and grade mappings using parametrized test cases.
"""

import pytest

from mac_audit.core.models import (
    AuditReport,
    CheckResult,
    Finding,
    ScanMode,
    SectionResult,
    Severity,
    Status,
)
from mac_audit.core.scoring import (
    SEVERITY_PENALTIES,
    compute_overall_score,
    compute_section_score,
    score_to_grade,
)


def _make_section(findings: list[Finding]) -> SectionResult:
    """Build a SectionResult containing a single check with given findings.

    Args:
        findings: List of Finding objects to include in the section.

    Returns:
        A SectionResult wrapping one CheckResult with the provided findings.
    """
    check = CheckResult(
        check_id="test.check",
        check_name="Test Check",
        section="test",
        findings=findings,
    )
    return SectionResult(
        section_id="test",
        section_name="Test Section",
        checks=[check],
    )


def _make_finding(status: Status, severity: Severity) -> Finding:
    """Build a minimal Finding with specified status and severity.

    Args:
        status: The finding status.
        severity: The finding severity level.

    Returns:
        A Finding with the given status and severity.
    """
    return Finding(
        check_id="test.check",
        title="Test",
        status=status,
        severity=severity,
        description="Test finding.",
    )


def _make_report(sections: list[SectionResult]) -> AuditReport:
    """Build a minimal AuditReport with given sections.

    Args:
        sections: List of SectionResult objects.

    Returns:
        An AuditReport wrapping the given sections.
    """
    from datetime import datetime, timezone

    return AuditReport(
        report_id="test",
        timestamp=datetime.now(timezone.utc),
        mac_os_version="15.0",
        hostname="test",
        scan_mode=ScanMode.FULL,
        sections=sections,
    )


class TestComputeSectionScore:
    """Tests for compute_section_score with various finding combinations."""

    def test_perfect_score(self):
        """Section with only PASS findings scores 100."""
        section = _make_section([
            _make_finding(Status.PASS, Severity.INFO),
            _make_finding(Status.PASS, Severity.CRITICAL),
        ])
        score = compute_section_score(section)
        assert score == 100.0

    def test_critical_failure_deduction(self):
        """A single CRITICAL FAIL finding deducts 25 points."""
        section = _make_section([
            _make_finding(Status.FAIL, Severity.CRITICAL),
        ])
        score = compute_section_score(section)
        assert score == 100.0 - SEVERITY_PENALTIES[Severity.CRITICAL]
        assert score == 75.0

    def test_high_failure_deduction(self):
        """A single HIGH FAIL finding deducts 15 points."""
        section = _make_section([
            _make_finding(Status.FAIL, Severity.HIGH),
        ])
        score = compute_section_score(section)
        assert score == 85.0

    def test_medium_failure_deduction(self):
        """A single MEDIUM FAIL finding deducts 8 points."""
        section = _make_section([
            _make_finding(Status.FAIL, Severity.MEDIUM),
        ])
        score = compute_section_score(section)
        assert score == 92.0

    def test_low_failure_deduction(self):
        """A single LOW FAIL finding deducts 3 points."""
        section = _make_section([
            _make_finding(Status.FAIL, Severity.LOW),
        ])
        score = compute_section_score(section)
        assert score == 97.0

    def test_info_failure_no_deduction(self):
        """An INFO FAIL finding deducts 0 points."""
        section = _make_section([
            _make_finding(Status.FAIL, Severity.INFO),
        ])
        score = compute_section_score(section)
        assert score == 100.0

    def test_warning_also_deducts(self):
        """WARNING status findings also incur severity penalties."""
        section = _make_section([
            _make_finding(Status.WARNING, Severity.HIGH),
        ])
        score = compute_section_score(section)
        assert score == 85.0

    def test_multiple_failures(self):
        """Multiple failures accumulate their deductions."""
        section = _make_section([
            _make_finding(Status.FAIL, Severity.CRITICAL),
            _make_finding(Status.FAIL, Severity.HIGH),
            _make_finding(Status.FAIL, Severity.MEDIUM),
        ])
        expected = 100.0 - 25.0 - 15.0 - 8.0
        score = compute_section_score(section)
        assert score == expected

    def test_score_clamps_at_zero(self):
        """Score never goes below zero even with many failures."""
        section = _make_section([
            _make_finding(Status.FAIL, Severity.CRITICAL),
            _make_finding(Status.FAIL, Severity.CRITICAL),
            _make_finding(Status.FAIL, Severity.CRITICAL),
            _make_finding(Status.FAIL, Severity.CRITICAL),
            _make_finding(Status.FAIL, Severity.CRITICAL),
        ])
        score = compute_section_score(section)
        assert score == 0.0

    def test_empty_section_scores_100(self):
        """Section with no checks at all scores 100."""
        section = SectionResult(
            section_id="empty",
            section_name="Empty",
            checks=[],
        )
        score = compute_section_score(section)
        assert score == 100.0

    def test_pass_findings_mixed_with_fails(self):
        """PASS findings do not offset FAIL penalties."""
        section = _make_section([
            _make_finding(Status.PASS, Severity.INFO),
            _make_finding(Status.FAIL, Severity.MEDIUM),
            _make_finding(Status.PASS, Severity.INFO),
        ])
        score = compute_section_score(section)
        assert score == 92.0


class TestComputeOverallScore:
    """Tests for compute_overall_score weighted average calculation."""

    def test_empty_report_scores_100(self):
        """Report with no sections defaults to score 100."""
        report = _make_report([])
        assert compute_overall_score(report) == 100.0

    def test_single_known_section(self):
        """Report with one known section uses its weight."""
        section = SectionResult(
            section_id="system",
            section_name="System Configuration",
            score=80.0,
        )
        report = _make_report([section])
        # Single section: weighted_sum / total_weight = 80 * 0.25 / 0.25 = 80
        assert compute_overall_score(report) == 80.0

    def test_overall_weighted_score(self):
        """Multiple sections produce a correctly weighted average."""
        sections = [
            SectionResult(
                section_id="system",
                section_name="System",
                score=80.0,
            ),
            SectionResult(
                section_id="network",
                section_name="Network",
                score=60.0,
            ),
        ]
        report = _make_report(sections)
        # system weight=0.25, network weight=0.20
        expected = (80.0 * 0.25 + 60.0 * 0.20) / (0.25 + 0.20)
        result = compute_overall_score(report)
        assert abs(result - expected) < 0.01

    def test_unknown_section_gets_default_weight(self):
        """Unknown section IDs receive the default weight of 0.1."""
        section = SectionResult(
            section_id="unknown_section",
            section_name="Unknown",
            score=50.0,
        )
        report = _make_report([section])
        # Default weight 0.1 -> 50 * 0.1 / 0.1 = 50
        assert compute_overall_score(report) == 50.0


class TestScoreToGrade:
    """Tests for score_to_grade letter grade mapping."""

    @pytest.mark.parametrize(
        ("score", "expected_grade"),
        [
            (100.0, "A+"),
            (95.0, "A+"),
            (94.9, "A"),
            (85.0, "A"),
            (84.9, "B"),
            (70.0, "B"),
            (69.9, "C"),
            (55.0, "C"),
            (54.9, "D"),
            (40.0, "D"),
            (39.9, "F"),
            (0.0, "F"),
        ],
    )
    def test_score_to_grade(self, score: float, expected_grade: str):
        """Score {score} should map to grade {expected_grade}."""
        assert score_to_grade(score) == expected_grade
