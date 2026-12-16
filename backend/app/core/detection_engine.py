from app.core.url_validator import validate_and_normalize_url
from app.core.feature_extractor import extract_url_features
from app.core.risk_scorer import calculate_risk

def analyze_url(raw_url: str) -> dict:
    validated = validate_and_normalize_url(raw_url)

    features = extract_url_features(validated)

    risk = calculate_risk(features)

    return {
        "original_url": validated["original_url"],
        "normalized_url": validated["normalized_url"],
        "domain": validated["hostname"],
        "risk_score": risk["risk_score"],
        "risk_level": risk["risk_level"],
        "is_suspicious": risk["is_suspicious"],
        "reasons": risk["reasons"],
        "features": features,
        "detection_method": "rule_based",
        "disclaimer": (
            "This is a heuristic assessment, not proof that a website "
            "is malicious or safe."
        ),
    }