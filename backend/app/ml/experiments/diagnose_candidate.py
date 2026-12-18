
import csv
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit

import joblib
import numpy as np

from app.ml.features import extract_features


BASE_DIR = Path(__file__).resolve().parents[3]

DATASET_PATH = (
    BASE_DIR
    / "data"
    / "processed"
    / "experiments"
    / "phiusiil_candidate_v2.csv"
)

MODEL_PATH = (
    BASE_DIR
    / "artifacts"
    / "experiments"
    / "model_v2"
    / "phishguard_model_v2_candidate.joblib"
)

ROBUSTNESS_PATH = (
    BASE_DIR
    / "data"
    / "evaluation"
    / "legitimate_mult_page_urls.csv"
)


def percentile(values, percentile_value):
    if not values:
        return 0.0
    return float(np.percentile(values, percentile_value))


def audit_training_distribution():
    print("\n========== TRAINING DATA DISTRIBUTION ==========")

    groups = {
        0: defaultdict(list),
        1: defaultdict(list),
    }

    counts = defaultdict(int)

    with DATASET_PATH.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        reader = csv.DictReader(file)

        for row in reader:
            url = row["url"].strip()
            label = int(row["label"])

            parsed = urlsplit(url)
            hostname = (parsed.hostname or "").lower()

            features = extract_features(url)

            counts[label] += 1

            groups[label]["www"].append(
                int(hostname.startswith("www."))
            )

            groups[label]["has_path"].append(
                int(bool(parsed.path and parsed.path != "/"))
            )

            groups[label]["path_length"].append(
                features["path_length"]
            )

            groups[label]["subdomain_count"].append(
                features["subdomain_count"]
            )

            groups[label]["url_length"].append(
                features["url_length"]
            )

            groups[label]["uses_https"].append(
                features["uses_https"]
            )

    for label, name in [(0, "LEGITIMATE"), (1, "PHISHING")]:
        data = groups[label]
        total = counts[label]

        print(f"\n{name}")
        print("Records:", total)

        for feature in [
            "www",
            "has_path",
            "uses_https",
        ]:
            values = data[feature]
            percentage = 100 * sum(values) / len(values)

            print(
                f"{feature}: "
                f"{sum(values)}/{total} "
                f"({percentage:.2f}%)"
            )

        for feature in [
            "path_length",
            "subdomain_count",
            "url_length",
        ]:
            values = data[feature]

            print(
                f"{feature}: "
                f"median={percentile(values, 50):.2f}, "
                f"p90={percentile(values, 90):.2f}, "
                f"mean={np.mean(values):.2f}"
            )


def inspect_model_contributions():
    print("\n========== LOGISTIC REGRESSION COEFFICIENTS ==========")

    artifact = joblib.load(MODEL_PATH)
    model = artifact["model"]

    vectorizer = model.named_steps["vectorizer"]
    classifier = model.named_steps["classifier"]

    feature_names = vectorizer.get_feature_names_out()
    classes = list(classifier.classes_)

    if 1 not in classes:
        raise ValueError("Phishing class label 1 not found.")

    class_index = classes.index(1)

    # Binary Logistic Regression stores one coefficient row.
    if len(classes) == 2 and classifier.coef_.shape[0] == 1:
        coefficients = classifier.coef_[0]
    else:
        coefficients = classifier.coef_[class_index]

    ranked = sorted(
        zip(feature_names, coefficients),
        key=lambda item: item[1],
    )

    print("\nStrongest features associated with LEGITIMATE:")
    for name, value in ranked[:15]:
        print(f"{name:35s} {value: .6f}")

    print("\nStrongest features associated with PHISHING:")
    for name, value in reversed(ranked[-15:]):
        print(f"{name:35s} {value: .6f}")

    print("\n========== URL-LEVEL FEATURE CONTRIBUTIONS ==========")

    print("Model threshold:", artifact["threshold"])
    print("Model version:", artifact["version"])

    with ROBUSTNESS_PATH.open(
        "r",
        encoding="utf-8-sig",
        newline="",
    ) as file:

        reader = csv.DictReader(file)

        for row in reader:
            url = row["url"].strip()
            actual = int(row["label"])

            features = extract_features(url)

            transformed = vectorizer.transform([features])

            contributions = []

            for index, value in zip(
                transformed.indices,
                transformed.data,
            ):
                contribution = (
                    float(value) * float(coefficients[index])
                )

                contributions.append((
                    feature_names[index],
                    float(value),
                    contribution,
                ))

            contributions.sort(
                key=lambda item: item[2],
                reverse=True,
            )

            probability = float(
                model.predict_proba([features])[0][class_index]
            )

            print("\n----------------------------------------")
            print("URL:", url)
            print("Actual label:", actual)
            print("Phishing probability:", round(probability, 6))

            print("\nTop positive phishing contributions:")
            for name, value, contribution in contributions[:8]:
                print(
                    f"{name:35s} "
                    f"value={value:10.4f} "
                    f"contribution={contribution: .6f}"
                )

            print("\nTop negative phishing contributions:")
            for name, value, contribution in reversed(
                contributions[-8:]
            ):
                print(
                    f"{name:35s} "
                    f"value={value:10.4f} "
                    f"contribution={contribution: .6f}"
                )


def main():
    if not DATASET_PATH.exists():
        raise FileNotFoundError(DATASET_PATH)

    if not MODEL_PATH.exists():
        raise FileNotFoundError(MODEL_PATH)

    audit_training_distribution()
    inspect_model_contributions()

    print("\n========== DIAGNOSTIC COMPLETED ==========")
    print("No model or dataset files were modified.")


if __name__ == "__main__":
    main()
