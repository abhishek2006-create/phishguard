import csv
import json
from datetime import datetime, timezone
from pathlib import Path

import joblib
from sklearn.metrics import confusion_matrix

from app.ml.features import extract_features


# ============================================================
# PATHS
# ============================================================

BACKEND_DIR = Path(__file__).resolve().parents[3]

DATASET_PATH = (
    BACKEND_DIR
    / "data"
    / "evaluation"
    / "legitimate_mult_page_urls.csv"
)

CANDIDATE_MODEL_PATH = (
    BACKEND_DIR
    / "artifacts"
    / "experiments"
    / "model_v2"
    / "phishguard_model_v2_candidate.joblib"
)

# Existing production-model results, for optional comparison.
BASELINE_RESULTS_PATH = (
    BACKEND_DIR
    / "artifacts"
    / "evaluation"
    / "robustness"
    / "legitimate_predictions.csv"
)

OUTPUT_DIR = (
    BACKEND_DIR
    / "artifacts"
    / "experiments"
    / "model_v2"
    / "robustness"
)

PREDICTIONS_PATH = OUTPUT_DIR / "candidate_legitimate_predictions.csv"
REPORT_PATH = OUTPUT_DIR / "candidate_robustness_report.json"


# ============================================================
# LOAD OPTIONAL PRODUCTION BASELINE RESULTS
# ============================================================

def load_baseline_results():
    """Load previous production predictions if available."""

    if not BASELINE_RESULTS_PATH.exists():
        return {}

    baseline = {}

    with BASELINE_RESULTS_PATH.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:
        reader = csv.DictReader(file)

        for row in reader:
            baseline[row["url"]] = row

    return baseline


# ============================================================
# LOAD CANDIDATE MODEL
# ============================================================

def load_candidate_model():
    if not CANDIDATE_MODEL_PATH.exists():
        raise FileNotFoundError(
            f"Candidate model not found:\n{CANDIDATE_MODEL_PATH}"
        )

    artifact = joblib.load(CANDIDATE_MODEL_PATH)

    required_keys = {
        "model",
        "threshold",
        "algorithm",
        "version",
    }

    missing = required_keys - set(artifact)

    if missing:
        raise ValueError(
            f"Candidate artifact is missing fields: {missing}"
        )

    model = artifact["model"]
    threshold = float(artifact["threshold"])

    if not hasattr(model, "predict_proba"):
        raise TypeError("Candidate model does not support predict_proba.")

    if not 0 < threshold < 1:
        raise ValueError(f"Invalid candidate threshold: {threshold}")

    classifier = model.named_steps["classifier"]

    if 1 not in list(classifier.classes_):
        raise ValueError("Candidate model does not contain phishing class 1.")

    return artifact


# ============================================================
# MAIN EVALUATION
# ============================================================

def main():
    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Evaluation dataset not found:\n{DATASET_PATH}"
        )

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    artifact = load_candidate_model()

    model = artifact["model"]
    threshold = float(artifact["threshold"])
    algorithm = artifact["algorithm"]
    model_version = artifact["version"]

    classifier = model.named_steps["classifier"]
    phishing_class_index = list(classifier.classes_).index(1)

    baseline_results = load_baseline_results()

    actual_labels = []
    predicted_labels = []
    results = []

    print("\n========== CANDIDATE ROBUSTNESS TEST ==========")
    print("Candidate algorithm:", algorithm)
    print("Candidate version:", model_version)
    print("Candidate threshold:", threshold)
    print("Production model loaded: False")

    with DATASET_PATH.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        reader = csv.DictReader(file)

        required_columns = {"url", "label", "source"}

        if not required_columns.issubset(reader.fieldnames or []):
            raise ValueError(
                f"CSV must contain columns: {required_columns}"
            )

        for row_number, row in enumerate(reader, start=2):

            url = row["url"].strip()

            if not url:
                raise ValueError(
                    f"Empty URL at CSV row {row_number}."
                )

            try:
                actual = int(row["label"])
            except (ValueError, TypeError):
                raise ValueError(
                    f"Invalid label at CSV row {row_number}."
                )

            if actual not in (0, 1):
                raise ValueError(
                    f"Unsupported label at CSV row {row_number}: {actual}"
                )

            features = extract_features(url)

            probabilities = model.predict_proba([features])

            phishing_probability = float(
                probabilities[0][phishing_class_index]
            )

            predicted = (
                1 if phishing_probability >= threshold else 0
            )

            predicted_class = (
                "phishing" if predicted == 1 else "legitimate"
            )

            actual_class = (
                "phishing" if actual == 1 else "legitimate"
            )

            baseline = baseline_results.get(url)

            baseline_prediction = None
            baseline_probability = None

            if baseline:
                baseline_prediction = baseline.get("predicted_class")
                baseline_probability = baseline.get(
                    "phishing_probability"
                )

            result = {
                "url": url,
                "actual_label": actual,
                "actual_class": actual_class,
                "predicted_label": predicted,
                "predicted_class": predicted_class,
                "phishing_probability": phishing_probability,
                "threshold": threshold,
                "algorithm": algorithm,
                "model_version": model_version,
                "is_false_positive": actual == 0 and predicted == 1,
                "is_false_negative": actual == 1 and predicted == 0,
                "baseline_prediction": baseline_prediction,
                "baseline_phishing_probability": baseline_probability,
                "source": row.get("source", ""),
                "verification_note": row.get(
                    "verification_note", ""
                ),
            }

            results.append(result)
            actual_labels.append(actual)
            predicted_labels.append(predicted)

            baseline_text = (
                baseline_prediction
                if baseline_prediction is not None
                else "not available"
            )

            print(
                f"\n{url}\n"
                f"  Actual: {actual_class}\n"
                f"  Candidate: {predicted_class}\n"
                f"  Phishing probability: {phishing_probability:.4f}\n"
                f"  Previous production prediction: {baseline_text}"
            )

    # --------------------------------------------------------
    # Metrics
    # --------------------------------------------------------

    tn, fp, fn, tp = confusion_matrix(
        actual_labels,
        predicted_labels,
        labels=[0, 1],
    ).ravel()

    total = len(actual_labels)
    legitimate_count = actual_labels.count(0)
    phishing_count = actual_labels.count(1)

    fpr = (
        fp / (fp + tn)
        if (fp + tn)
        else 0.0
    )

    accuracy = (
        (tn + tp) / total
        if total
        else 0.0
    )

    baseline_comparable = [
        item for item in results
        if item["baseline_prediction"] is not None
    ]

    baseline_false_positives = sum(
        item["actual_label"] == 0
        and item["baseline_prediction"] == "phishing"
        for item in baseline_comparable
    )

    candidate_false_positives_comparable = sum(
        item["actual_label"] == 0
        and item["predicted_label"] == 1
        for item in baseline_comparable
    )

    report = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "dataset": str(DATASET_PATH),
        "candidate_model": str(CANDIDATE_MODEL_PATH),
        "algorithm": algorithm,
        "model_version": model_version,
        "threshold": threshold,
        "evaluation_type": "targeted legitimate multi-page URL robustness test",
        "warning": (
            "This is a small targeted diagnostic dataset. Candidate URLs "
            "must be manually verified before their labels are treated as "
            "ground truth. Results are not representative estimates of "
            "real-world performance."
        ),
        "production_model_modified": False,
        "total_samples": total,
        "actual_legitimate": legitimate_count,
        "actual_phishing": phishing_count,
        "confusion_matrix": {
            "true_negative": int(tn),
            "false_positive": int(fp),
            "false_negative": int(fn),
            "true_positive": int(tp),
        },
        "metrics": {
            "accuracy": accuracy,
            "false_positive_rate": fpr,
            "precision": None if tp + fp == 0 else tp / (tp + fp),
            "recall": None if tp + fn == 0 else tp / (tp + fn),
            "f1": None,
            "note": (
                "Precision, recall and F1 are not meaningful when this "
                "dataset contains only legitimate URLs."
                if phishing_count == 0
                else "Metrics are calculated from the available labels."
            ),
        },
        "baseline_comparison": {
            "comparable_urls": len(baseline_comparable),
            "baseline_false_positives": int(baseline_false_positives),
            "candidate_false_positives_on_comparable_urls": int(
                candidate_false_positives_comparable
            ),
        },
        "false_positive_urls": [
            item["url"]
            for item in results
            if item["is_false_positive"]
        ],
        "predictions": results,
    }

    with PREDICTIONS_PATH.open(
        "w",
        encoding="utf-8",
        newline="",
    ) as file:

        if results:
            writer = csv.DictWriter(
                file,
                fieldnames=list(results[0].keys()),
            )
            writer.writeheader()
            writer.writerows(results)

    with REPORT_PATH.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    # --------------------------------------------------------
    # Final summary
    # --------------------------------------------------------

    print("\n========== CANDIDATE ROBUSTNESS SUMMARY ==========")
    print("Total URLs:", total)
    print("Legitimate URLs:", legitimate_count)
    print("Phishing URLs:", phishing_count)
    print("True negatives:", tn)
    print("False positives:", fp)
    print("False-positive rate:", f"{fpr:.4f}")
    print("Accuracy:", f"{accuracy:.4f}")

    print("\nFalse-positive URLs:")

    false_positive_urls = report["false_positive_urls"]

    if false_positive_urls:
        for url in false_positive_urls:
            print("-", url)
    else:
        print("None")

    print("\n========== PRODUCTION COMPARISON ==========")
    print("Comparable URLs:", len(baseline_comparable))
    print("Previous production false positives:", baseline_false_positives)
    print(
        "Candidate false positives on comparable URLs:",
        candidate_false_positives_comparable,
    )

    print("\nSaved candidate results:")
    print(PREDICTIONS_PATH)
    print(REPORT_PATH)

    print("\nProduction model modified: False")


if __name__ == "__main__":
    main()