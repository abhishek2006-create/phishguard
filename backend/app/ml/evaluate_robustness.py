import csv
import json
from pathlib import Path
from datetime import datetime, timezone

from sklearn.metrics import (
    accuracy_score,
    precision_score,
    recall_score,
    f1_score,
    confusion_matrix,
)

from app.ml.inference import predict_phishing


BACKEND_DIR = Path(__file__).resolve().parents[2]

DATASET_PATH = (
    BACKEND_DIR
    / "data"
    / "evaluation"
    / "legitimate_mult_page_urls.csv"
)

OUTPUT_DIR = (
    BACKEND_DIR
    / "artifacts"
    / "evaluation"
    / "robustness"
)

PREDICTIONS_PATH = OUTPUT_DIR / "legitimate_predictions.csv"
REPORT_PATH = OUTPUT_DIR / "legitimate_robustness_report.json"


def main():
    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Evaluation dataset not found: {DATASET_PATH}"
        )

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    actual_labels = []
    predicted_labels = []
    results = []

    with DATASET_PATH.open(
        "r",
        encoding="utf-8-sig",
        newline=""
    ) as file:
        reader = csv.DictReader(file)

        required_columns = {"url", "label", "source"}

        if not required_columns.issubset(reader.fieldnames or []):
            raise ValueError(
                f"CSV must contain columns: {required_columns}"
            )

        for row_number, row in enumerate(reader, start=2):
            url = row["url"].strip()
            actual = int(row["label"])

            if actual not in (0, 1):
                raise ValueError(
                    f"Invalid label at CSV row {row_number}: {actual}"
                )

            prediction = predict_phishing(url)

            if prediction.get("status") != "available":
                raise RuntimeError(
                    f"Model unavailable for {url}: {prediction}"
                )

            predicted = (
                1 if prediction["prediction"] == "phishing" else 0
            )

            probability = float(
                prediction["phishing_probability"]
            )

            actual_labels.append(actual)
            predicted_labels.append(predicted)

            result = {
                "url": url,
                "actual_label": actual,
                "predicted_label": predicted,
                "actual_class": (
                    "phishing" if actual == 1 else "legitimate"
                ),
                "predicted_class": prediction["prediction"],
                "phishing_probability": probability,
                "threshold": prediction["threshold"],
                "algorithm": prediction["algorithm"],
                "model_version": prediction["model_version"],
                "is_false_positive": actual == 0 and predicted == 1,
                "is_false_negative": actual == 1 and predicted == 0,
                "source": row.get("source", ""),
                "verification_note": row.get(
                    "verification_note", ""
                ),
            }

            results.append(result)

            print(
                f"{url}\n"
                f"  Actual: {result['actual_class']}"
                f" | Predicted: {result['predicted_class']}"
                f" | Phishing probability: {probability:.4f}"
            )

    tn, fp, fn, tp = confusion_matrix(
        actual_labels,
        predicted_labels,
        labels=[0, 1]
    ).ravel()

    total = len(actual_labels)

    report = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "dataset": str(DATASET_PATH),
        "model_version": results[0]["model_version"] if results else None,
        "algorithm": results[0]["algorithm"] if results else None,
        "evaluation_type": "targeted legitimate URL robustness test",
        "warning": (
            "Candidate URLs must be manually verified before their "
            "labels are treated as ground truth. This small targeted "
            "dataset is not a representative estimate of real-world "
            "performance."
        ),
        "total_samples": total,
        "confusion_matrix": {
            "true_negative": int(tn),
            "false_positive": int(fp),
            "false_negative": int(fn),
            "true_positive": int(tp),
        },
        "metrics": {
            "accuracy": accuracy_score(
                actual_labels, predicted_labels
            ),
            "precision": precision_score(
                actual_labels, predicted_labels, zero_division=0
            ),
            "recall": recall_score(
                actual_labels, predicted_labels, zero_division=0
            ),
            "f1": f1_score(
                actual_labels, predicted_labels, zero_division=0
            ),
            "false_positive_rate": (
                fp / (fp + tn) if (fp + tn) else 0.0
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
        "w", encoding="utf-8", newline=""
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=list(results[0].keys())
        )
        writer.writeheader()
        writer.writerows(results)

    with REPORT_PATH.open("w", encoding="utf-8") as file:
        json.dump(report, file, indent=4)

    print("\n========== ROBUSTNESS EVALUATION ==========")
    print(f"Total URLs:          {total}")
    print(f"True negatives:      {tn}")
    print(f"False positives:     {fp}")
    print(f"Accuracy:            {report['metrics']['accuracy']:.4f}")
    print(f"Precision:           {report['metrics']['precision']:.4f}")
    print(f"Recall:              {report['metrics']['recall']:.4f}")
    print(f"F1 score:            {report['metrics']['f1']:.4f}")
    print(
        "False-positive rate: "
        f"{report['metrics']['false_positive_rate']:.4f}"
    )

    print("\nFalse-positive URLs:")
    if report["false_positive_urls"]:
        for url in report["false_positive_urls"]:
            print(f"  - {url}")
    else:
        print("  None")

    print("\nSaved files:")
    print(PREDICTIONS_PATH)
    print(REPORT_PATH)


if __name__ == "__main__":
    main()
