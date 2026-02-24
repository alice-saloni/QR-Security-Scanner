"""
Scoring Engine Module

Produces the final Security Score (0-100) by combining results from
URL analysis, reputation checks, heuristic analysis, and ML predictions.

Score ranges:
    0-30   -> SAFE
    31-60  -> CAUTION
    61-85  -> SUSPICIOUS
    86-100 -> DANGEROUS
"""

from enum import Enum
from typing import Any, Dict, Optional


class Verdict(str, Enum):
    SAFE = "SAFE"
    CAUTION = "CAUTION"
    SUSPICIOUS = "SUSPICIOUS"
    DANGEROUS = "DANGEROUS"


# Weight each component contributes to the final score
WEIGHTS = {
    "reputation": 0.30,
    "heuristics": 0.30,
    "url_analysis": 0.20,
    "ml_prediction": 0.20,
}


def _url_analysis_score(url_analysis: Dict[str, Any]) -> float:
    """Derive a 0-100 sub-score from URL analysis results."""
    score = 0.0

    # Penalize non-HTTPS
    if url_analysis.get("scheme") != "https":
        score += 20

    # Penalize invalid or missing SSL certificate
    ssl_info = url_analysis.get("ssl", {})
    if not ssl_info.get("is_valid", False):
        score += 20

    # Penalize many redirects
    redirects = url_analysis.get("redirects", {})
    redirect_count = redirects.get("redirect_count", 0)
    score += min(redirect_count * 8, 30)

    # Penalize young domains (< 30 days)
    whois_info = url_analysis.get("whois", {})
    domain_age = whois_info.get("domain_age_days")
    if domain_age is not None:
        if domain_age < 30:
            score += 30
        elif domain_age < 90:
            score += 15
        elif domain_age < 365:
            score += 5

    return min(score, 100)


def compute_score(
    reputation_score: float = 0,
    heuristic_score: float = 0,
    url_analysis: Optional[Dict[str, Any]] = None,
    ml_score: Optional[float] = None,
) -> Dict[str, Any]:
    """Compute the final security score.

    Args:
        reputation_score: Score from reputation module (0-100).
        heuristic_score: Score from heuristics module (0-100).
        url_analysis: Full URL analysis dict.
        ml_score: ML-predicted maliciousness probability (0-100).

    Returns:
        Dict with final_score, verdict, and component breakdown.
    """
    url_score = _url_analysis_score(url_analysis or {})
    ml = ml_score if ml_score is not None else 0

    # Weighted combination
    final = (
        WEIGHTS["reputation"] * reputation_score
        + WEIGHTS["heuristics"] * heuristic_score
        + WEIGHTS["url_analysis"] * url_score
        + WEIGHTS["ml_prediction"] * ml
    )
    final = round(min(max(final, 0), 100), 1)

    # Determine verdict
    if final <= 30:
        verdict = Verdict.SAFE
    elif final <= 60:
        verdict = Verdict.CAUTION
    elif final <= 85:
        verdict = Verdict.SUSPICIOUS
    else:
        verdict = Verdict.DANGEROUS

    return {
        "final_score": final,
        "verdict": verdict.value,
        "breakdown": {
            "reputation_score": round(reputation_score, 1),
            "heuristic_score": round(heuristic_score, 1),
            "url_analysis_score": round(url_score, 1),
            "ml_score": round(ml, 1) if ml_score is not None else None,
        },
        "weights": WEIGHTS,
    }
