
from functools import lru_cache
from pathlib import Path

import joblib

from app.ml.features import extract_features


MODEL_PATH = (
    Path(__file__).resolve().parents[2]
    / "artifacts"
    / "models"
    / "phishguard_model.joblib"
)


class ModelArtifactError(RuntimeError):
    """Raised when the trained model cannot be loaded or used."""


@lru_cache(maxsize=1)
def load_model_artifact() -> dict:
    """Load and validate the saved model once per application process."""

    if not MODEL_PATH.is_file():
        raise ModelArtifactError("Trained model artifact is missing.")

    try:
        artifact = joblib.load(MODEL_PATH)

    except Exception as exc:
        raise ModelArtifactError(
            "Trained model artifact could not be loaded."
        ) from exc

    if not isinstance(artifact, dict):
        raise ModelArtifactError(
            "Invalid model artifact format."
        )

    model = artifact.get("model")
    threshold = artifact.get("threshold")
    feature_names = artifact.get("feature_names")

    if model is None:
        raise ModelArtifactError(
            "Model is missing from the artifact."
        )

    # The trained model must be a pipeline containing
    # DictVectorizer followed by a classifier.
    if not hasattr(model, "named_steps"):
        raise ModelArtifactError(
            "Saved model does not contain a valid pipeline."
        )

    if "vectorizer" not in model.named_steps:
        raise ModelArtifactError(
            "Feature vectorizer is missing from the model."
        )

    if "classifier" not in model.named_steps:
        raise ModelArtifactError(
            "Classifier is missing from the model."
        )

    vectorizer = model.named_steps["vectorizer"]

    classifier = model.named_steps["classifier"]

    if not hasattr(vectorizer, "transform"):
        raise ModelArtifactError(
            "Model feature vectorizer is invalid."
        )

    if not hasattr(classifier, "predict_proba"):
        raise ModelArtifactError(
            "Classifier does not support probability predictions."
        )

    if not isinstance(threshold, (int, float)) or not 0 <= threshold <= 1:
        raise ModelArtifactError(
            "Model threshold is invalid."
        )

    if not isinstance(feature_names, (list, tuple)):
        raise ModelArtifactError(
            "Model feature metadata is missing."
        )

    # Compare saved transformed feature names with the actual
    # DictVectorizer output, NOT with raw feature dictionary keys.
    try:
        actual_model_features = vectorizer.get_feature_names_out().tolist()

    except Exception as exc:
        raise ModelArtifactError(
            "Could not validate model feature metadata."
        ) from exc

    if set(feature_names) != set(actual_model_features):
        raise ModelArtifactError(
            "Saved model feature metadata does not match its vectorizer."
        )

    if not hasattr(classifier, "classes_") or 1 not in classifier.classes_:
        raise ModelArtifactError(
            "Model does not contain the phishing class."
        )

    return artifact


def predict_phishing(url: str) -> dict:
    """Return the model's estimated phishing probability and prediction."""

    try:
        artifact = load_model_artifact()

        # Extract the original feature dictionary.
        features = extract_features(url)

        # The pipeline automatically applies DictVectorizer
        # before passing features to the classifier.
        model = artifact["model"]

        probabilities = model.predict_proba([features])[0]

        classifier = model.named_steps["classifier"]

        classes = list(classifier.classes_)

        if 1 not in classes:
            raise ModelArtifactError(
                "Phishing class is missing from the trained model."
            )

        phishing_index = classes.index(1)

        phishing_probability = float(
            probabilities[phishing_index]
        )

        threshold = float(artifact["threshold"])

        return {
            "status": "available",

            "algorithm": artifact.get(
                "algorithm",
                "unknown",
            ),

            "prediction": (
                "phishing"
                if phishing_probability >= threshold
                else "legitimate"
            ),

            "phishing_probability": round(
                phishing_probability,
                6,
            ),

            "threshold": threshold,

            "model_version": artifact.get("version"),
        }

    except ModelArtifactError:
        raise

    except Exception as exc:
        raise ModelArtifactError(
            "ML prediction failed."
        ) from exc
