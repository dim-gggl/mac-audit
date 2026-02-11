"""Security scoring engine.

Computes numerical security scores (0-100) from audit findings.
Each section receives a weighted score based on the severity and
status of its findings. The overall score is a weighted average
of all section scores.
"""

from mac_audit.core.models import AuditReport, SectionResult, Severity, Status

# Section weights for overall score (must sum to 1.0)
SECTION_WEIGHTS: dict[str, float] = {
    "network": 0.20,
    "system": 0.25,
    "applications": 0.15,
    "privacy": 0.15,
    "firewall": 0.15,
    "persistence": 0.10,
}

# Point deductions per severity level for failed checks
SEVERITY_PENALTIES: dict[Severity, float] = {
    Severity.CRITICAL: 25.0,
    Severity.HIGH: 15.0,
    Severity.MEDIUM: 8.0,
    Severity.LOW: 3.0,
    Severity.INFO: 0.0,
}

# Grade thresholds and corresponding letter grades
_GRADE_THRESHOLDS: list[tuple[float, str]] = [
    (95, "A+"),
    (85, "A"),
    (70, "B"),
    (55, "C"),
    (40, "D"),
    (0, "F"),
]


def compute_section_score(section: SectionResult) -> float:
    """Compute a security score for a single section.

    Starts at 100 and deducts points based on the severity of
    each failed or warning finding, clamped to a minimum of 0.

    Args:
        section: The section result containing all check outcomes.

    Returns:
        A float between 0 and 100 representing the section security score.
    """
    score = 100.0

    for check in section.checks:
        for finding in check.findings:
            if finding.status in (Status.FAIL, Status.WARNING):
                penalty = SEVERITY_PENALTIES.get(finding.severity, 0.0)
                score -= penalty

    return max(0.0, score)


def compute_overall_score(report: AuditReport) -> float:
    """Compute the weighted overall security score from all sections.

    Uses predefined section weights to calculate a weighted average
    of individual section scores. Sections not present in the report
    are excluded and their weight redistributed proportionally.

    Args:
        report: The complete audit report with scored sections.

    Returns:
        A float between 0 and 100 representing the overall security score.
    """
    if not report.sections:
        return 100.0

    total_weight = 0.0
    weighted_sum = 0.0

    for section in report.sections:
        weight = SECTION_WEIGHTS.get(section.section_id, 0.1)
        weighted_sum += section.score * weight
        total_weight += weight

    if total_weight == 0:
        return 100.0

    return weighted_sum / total_weight


def score_to_grade(score: float) -> str:
    """Convert a numerical score to a letter grade.

    Args:
        score: Security score between 0 and 100.

    Returns:
        A letter grade string: A+, A, B, C, D, or F.
    """
    for threshold, grade in _GRADE_THRESHOLDS:
        if score >= threshold:
            return grade
    return "F"
