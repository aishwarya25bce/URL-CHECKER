# modules/risk_scorer.py

from config import Config


def calculate_risk_score(redirect_info: dict,
                         pattern_result: dict,
                         domain_result: dict) -> dict:
    """
    Combines all module risk points and returns final risk analysis.
    """

    total_points = 0

    # 🔹 Pattern Risk
    pattern_points = pattern_result.get("risk_points", 0)
    total_points += pattern_points

    # 🔹 Domain Risk
    domain_points = domain_result.get("risk_points", 0)
    total_points += domain_points

    # 🔹 Redirect Risk
    redirect_points = redirect_info.get("risk_points", 0)
    total_points += redirect_points

    # 🔹 Normalize score to max 100
    if total_points > 100:
        total_points = 100

    # 🔹 Risk Level Classification
    if total_points >= Config.HIGH_RISK_THRESHOLD:
        risk_level = "HIGH RISK"
    elif total_points >= Config.MEDIUM_RISK_THRESHOLD:
        risk_level = "MEDIUM RISK"
    else:
        risk_level = "SAFE"

    # 🔹 Generate Explanation
    reasons = []

    if pattern_points > 0:
        reasons.append("Suspicious URL patterns detected")

    if domain_result.get("is_new_domain"):
        reasons.append("Domain is newly registered")

    if not domain_result.get("has_ssl"):
        reasons.append("No SSL certificate detected")

    if redirect_info.get("multiple_redirects"):
        reasons.append("Multiple redirects detected")

    if redirect_info.get("redirect_loop"):
        reasons.append("Redirect loop detected")

    result = {
        "total_score": total_points,
        "risk_level": risk_level,
        "breakdown": {
            "pattern_score": pattern_points,
            "domain_score": domain_points,
            "redirect_score": redirect_points
        },
        "reasons": reasons
    }

    return result