"""Tests for the scoring engine module."""

from app.core.scoring_engine import compute_score, Verdict


def test_compute_score_safe():
    result = compute_score(reputation_score=0, heuristic_score=0)
    assert result["final_score"] <= 30
    assert result["verdict"] == Verdict.SAFE.value


def test_compute_score_dangerous():
    result = compute_score(
        reputation_score=100,
        heuristic_score=100,
        url_analysis={"scheme": "http", "ssl": {"is_valid": False}, "redirects": {"redirect_count": 5}, "whois": {"domain_age_days": 5}},
        ml_score=100,
    )
    assert result["final_score"] > 85
    assert result["verdict"] == Verdict.DANGEROUS.value


def test_compute_score_caution():
    result = compute_score(reputation_score=40, heuristic_score=40)
    assert 31 <= result["final_score"] <= 60
    assert result["verdict"] == Verdict.CAUTION.value


def test_compute_score_has_breakdown():
    result = compute_score(reputation_score=50, heuristic_score=30, ml_score=20)
    assert "breakdown" in result
    assert result["breakdown"]["reputation_score"] == 50.0
    assert result["breakdown"]["heuristic_score"] == 30.0
    assert result["breakdown"]["ml_score"] == 20.0


def test_compute_score_no_ml():
    result = compute_score(reputation_score=0, heuristic_score=0, ml_score=None)
    assert result["breakdown"]["ml_score"] is None


def test_compute_score_young_domain():
    result = compute_score(
        url_analysis={"scheme": "http", "ssl": {"is_valid": False}, "redirects": {"redirect_count": 0}, "whois": {"domain_age_days": 10}},
    )
    # http + no ssl + young domain = significant url_analysis score
    assert result["final_score"] > 0


def test_verdict_boundaries():
    # Exactly at boundary
    result = compute_score(reputation_score=100, heuristic_score=0)
    # 0.30 * 100 = 30
    assert result["final_score"] == 30.0
    assert result["verdict"] == Verdict.SAFE.value
