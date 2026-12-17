
import logging

from app.core.url_validator import validate_and_normalize_url
from app.core.feature_extractor import extract_url_features
from app.core.risk_scorer import calculate_risk
from app.ml.inference import predict_phishing, ModelArtifactError


logger = logging.getLogger(__name__)


def analyze_url(raw_url: str) -> dict:
    # 1. Validate and normalize the submitted URL.
    validated = validate_and_normalize_url(raw_url)

    normalized_url = validated["normalized_url"]

    # 2. Run the existing rule-based detection.
    rule_features = extract_url_features(validated)
    risk = calculate_risk(rule_features)

    # 3. Run the trained ML model.
    try:
        ml_result = predict_phishing(normalized_url)

    except ModelArtifactError:
        logger.exception(
            "ML prediction unavailable; using rule-based assessment only."
        )

        ml_result = {
            "status": "unavailable",
            "algorithm": None,
            "prediction": None,
            "phishing_probability": None,
            "threshold": None,
            "model_version": None,
        }

    # 4. Return both assessments separately.
    return {
        "original_url": validated["original_url"],
        "normalized_url": normalized_url,
        "domain": validated["hostname"],

        # Existing rule-based results.
        "risk_score": risk["risk_score"],
        "risk_level": risk["risk_level"],
        "is_suspicious": risk["is_suspicious"],
        "reasons": risk["reasons"],
        "features": rule_features,

        # New ML results.
        "ml": ml_result,

        "detection_method": (
            "hybrid"
            if ml_result["status"] == "available"
            else "rule_based_fallback"
        ),

        "disclaimer": (
            "The rule-based risk score and ML prediction are estimates. "
            "Neither proves that a website is malicious or safe. "
            "A legitimate prediction does not guarantee website safety."
        ),
    }
