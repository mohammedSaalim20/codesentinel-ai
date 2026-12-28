from app.services.scoring import calculate_deterministic_scores, compute_priority_score


def test_compute_priority_score_clamps_range():
    finding = {"severity": "Critical", "confidence": "High", "category": "Secrets"}
    score = compute_priority_score(finding)
    assert 5 <= score <= 100
    assert score == 100


def test_compute_priority_score_low_info():
    finding = {"severity": "Informational", "confidence": "Low", "category": "Code Quality"}
    score = compute_priority_score(finding)
    assert score == 5


def test_calculate_scores_perfect_when_empty():
    result = calculate_deterministic_scores([])
    assert result["overallScore"] == 100
    assert result["securityScore"] == 100
    assert result["criticalCount"] == 0


def test_calculate_scores_excludes_fixed_and_false_positives():
    findings = [
        {"severity": "Critical", "confidence": "High", "category": "Security", "status": "Fixed"},
        {"severity": "High", "confidence": "High", "category": "Secrets", "status": "False Positive"},
        {"severity": "Medium", "confidence": "High", "category": "Code Quality", "status": "Open"},
    ]
    result = calculate_deterministic_scores(findings)
    # Only the Open Medium Code Quality finding counts (penalty = 5.0 * 1.0)
    assert result["securityScore"] == 100
    assert result["reliabilityScore"] == 95
    assert result["mediumCount"] == 1
    assert result["criticalCount"] == 0