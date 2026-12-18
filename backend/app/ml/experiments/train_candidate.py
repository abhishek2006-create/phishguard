
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import json
import warnings

import joblib
import numpy as np

from sklearn.ensemble import RandomForestClassifier
from sklearn.exceptions import UndefinedMetricWarning
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import (
    confusion_matrix,
    f1_score,
    recall_score,
)
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline

from app.ml.dataset import load_dataset
from app.ml.evaluate import evaluate_model


# ============================================================
# EXPERIMENT CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parents[3]

DATASET_PATH = (
    BASE_DIR / "data" / "processed" / "experiments"
    / "phiusiil_candidate_v2.csv"
)

OUTPUT_DIR = (
    BASE_DIR / "artifacts" / "experiments" / "model_v2"
)

MODEL_PATH = OUTPUT_DIR / "phishguard_model_v2_candidate.joblib"
METRICS_PATH = OUTPUT_DIR / "candidate_metrics.json"
COMPARISON_PATH = OUTPUT_DIR / "candidate_comparison.json"

RANDOM_STATE = 42
TEST_SIZE = 0.20
VALIDATION_SIZE = 0.20

MAX_VALIDATION_FPR = 0.01

warnings.filterwarnings(
    "ignore",
    category=UndefinedMetricWarning,
)


# ============================================================
# MODEL PIPELINE AND CANDIDATES
# ============================================================

def make_pipeline(classifier):
    return Pipeline([
        ("vectorizer", DictVectorizer(sparse=True)),
        ("classifier", classifier),
    ])


def build_candidates():
    candidates = {
        "logistic_regression": LogisticRegression(
            max_iter=2000,
            class_weight="balanced",
            random_state=RANDOM_STATE,
        ),

        "random_forest": RandomForestClassifier(
            n_estimators=300,
            max_depth=None,
            min_samples_leaf=2,
            class_weight="balanced",
            random_state=RANDOM_STATE,
            n_jobs=-1,
        ),
    }

    try:
        from xgboost import XGBClassifier

        candidates["xgboost"] = XGBClassifier(
            n_estimators=300,
            max_depth=6,
            learning_rate=0.05,
            subsample=0.8,
            colsample_bytree=0.8,
            eval_metric="logloss",
            random_state=RANDOM_STATE,
            n_jobs=-1,
        )

        print("XGBoost is available.")

    except ImportError:
        print("XGBoost unavailable. Skipping it.")

    return candidates


# ============================================================
# DOMAIN-BASED SPLITTING
# ============================================================

def create_group_split(features, labels, groups, test_size, seed):
    splitter = GroupShuffleSplit(
        n_splits=100,
        test_size=test_size,
        random_state=seed,
    )

    for train_indices, holdout_indices in splitter.split(
        features, labels, groups
    ):
        train_classes = {labels[i] for i in train_indices}
        holdout_classes = {labels[i] for i in holdout_indices}

        if train_classes == {0, 1} and holdout_classes == {0, 1}:
            return train_indices, holdout_indices

    raise ValueError(
        "Could not create domain-separated partitions containing "
        "both legitimate and phishing samples."
    )


def create_train_validation_test_split(features, labels, groups):
    if len(set(groups)) < 10:
        raise ValueError("At least 10 registered domains are required.")

    train_validation_indices, test_indices = create_group_split(
        features,
        labels,
        groups,
        TEST_SIZE,
        RANDOM_STATE,
    )

    remaining_features = [features[i] for i in train_validation_indices]
    remaining_labels = [labels[i] for i in train_validation_indices]
    remaining_groups = [groups[i] for i in train_validation_indices]

    relative_validation_size = VALIDATION_SIZE / (1.0 - TEST_SIZE)

    relative_train_indices, relative_validation_indices = create_group_split(
        remaining_features,
        remaining_labels,
        remaining_groups,
        relative_validation_size,
        RANDOM_STATE + 1,
    )

    train_indices = [
        train_validation_indices[i] for i in relative_train_indices
    ]

    validation_indices = [
        train_validation_indices[i] for i in relative_validation_indices
    ]

    train_groups = {groups[i] for i in train_indices}
    validation_groups = {groups[i] for i in validation_indices}
    test_groups = {groups[i] for i in test_indices}

    if (
        train_groups & validation_groups
        or train_groups & test_groups
        or validation_groups & test_groups
    ):
        raise RuntimeError("Registered-domain leakage detected.")

    return train_indices, validation_indices, test_indices


# ============================================================
# PROBABILITIES AND VALIDATION THRESHOLD SELECTION
# ============================================================

def get_phishing_probabilities(model, features):
    classifier = model.named_steps["classifier"]
    probabilities = model.predict_proba(features)

    classes = list(classifier.classes_)

    if 1 not in classes:
        raise ValueError("Phishing class 1 is missing from the model.")

    return probabilities[:, classes.index(1)]


def calculate_fpr(labels, predictions):
    tn, fp, fn, tp = confusion_matrix(
        labels,
        predictions,
        labels=[0, 1],
    ).ravel()

    denominator = tn + fp
    fpr = fp / denominator if denominator else 0.0

    return float(fpr), int(tn), int(fp), int(fn), int(tp)


def select_threshold(model, validation_features, validation_labels):
    probabilities = get_phishing_probabilities(
        model,
        validation_features,
    )

    results = []

    # Threshold selection uses validation data only.
    for step in range(5, 100):
        threshold = step / 100

        predictions = (probabilities >= threshold).astype(int)

        fpr, tn, fp, fn, tp = calculate_fpr(
            validation_labels,
            predictions,
        )

        results.append({
            "threshold": threshold,
            "f1": float(f1_score(
                validation_labels,
                predictions,
                zero_division=0,
            )),
            "recall": float(recall_score(
                validation_labels,
                predictions,
                zero_division=0,
            )),
            "fpr": fpr,
            "tn": tn,
            "fp": fp,
            "fn": fn,
            "tp": tp,
        })

    eligible = [
        item for item in results
        if item["fpr"] <= MAX_VALIDATION_FPR
    ]

    if eligible:
        selected = max(
            eligible,
            key=lambda item: (
                item["f1"],
                item["recall"],
                item["threshold"],
            ),
        )

        constraint_met = True

    else:
        # Do not pretend the FPR target was achieved.
        selected = min(
            results,
            key=lambda item: (
                item["fpr"],
                -item["f1"],
                -item["recall"],
            ),
        )

        constraint_met = False

    return selected, constraint_met


# ============================================================
# MAIN
# ============================================================

def main():
    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Candidate dataset not found: {DATASET_PATH}"
        )

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    print("\n========== LOADING CANDIDATE DATASET ==========")

    rows = load_dataset(DATASET_PATH)

    if not rows:
        raise ValueError("No usable candidate records found.")

    features = [row["features"] for row in rows]
    labels = [row["label"] for row in rows]
    groups = [row["domain_group"] for row in rows]

    print("Dataset:", DATASET_PATH)
    print("Samples:", len(rows))
    print("Classes:", dict(Counter(labels)))
    print("Registered domains:", len(set(groups)))

    if set(labels) != {0, 1}:
        raise ValueError("Dataset must contain both classes.")

    # --------------------------------------------------------
    # Split
    # --------------------------------------------------------

    train_indices, validation_indices, test_indices = (
        create_train_validation_test_split(
            features,
            labels,
            groups,
        )
    )

    x_train = [features[i] for i in train_indices]
    y_train = [labels[i] for i in train_indices]

    x_validation = [features[i] for i in validation_indices]
    y_validation = [labels[i] for i in validation_indices]

    x_test = [features[i] for i in test_indices]
    y_test = [labels[i] for i in test_indices]

    train_groups = {groups[i] for i in train_indices}
    validation_groups = {groups[i] for i in validation_indices}
    test_groups = {groups[i] for i in test_indices}

    print("\n========== DOMAIN-BASED SPLIT ==========")

    print(
        "Training:",
        len(x_train),
        "samples |",
        len(train_groups),
        "domains |",
        dict(Counter(y_train)),
    )

    print(
        "Validation:",
        len(x_validation),
        "samples |",
        len(validation_groups),
        "domains |",
        dict(Counter(y_validation)),
    )

    print(
        "Testing:",
        len(x_test),
        "samples |",
        len(test_groups),
        "domains |",
        dict(Counter(y_test)),
    )

    print(
        "Domain overlaps:",
        len(train_groups & validation_groups),
        len(train_groups & test_groups),
        len(validation_groups & test_groups),
    )

    # --------------------------------------------------------
    # Train and compare candidates
    # --------------------------------------------------------

    comparison = {}
    trained_models = {}

    print("\n========== TRAINING CANDIDATES ==========")

    for model_name, classifier in build_candidates().items():
        print(f"\nTraining {model_name}...")

        model = make_pipeline(classifier)
        model.fit(x_train, y_train)

        selected, constraint_met = select_threshold(
            model,
            x_validation,
            y_validation,
        )

        trained_models[model_name] = model

        comparison[model_name] = {
            "validation_f1": round(selected["f1"], 6),
            "validation_recall": round(selected["recall"], 6),
            "validation_fpr": round(selected["fpr"], 6),
            "selected_threshold": selected["threshold"],
            "fpr_constraint": MAX_VALIDATION_FPR,
            "fpr_constraint_met": constraint_met,
            "validation_confusion_matrix": {
                "tn": selected["tn"],
                "fp": selected["fp"],
                "fn": selected["fn"],
                "tp": selected["tp"],
            },
        }

        print("Validation F1:", round(selected["f1"], 4))
        print("Validation recall:", round(selected["recall"], 4))
        print("Validation FPR:", round(selected["fpr"], 4))
        print("Threshold:", selected["threshold"])
        print("FPR constraint met:", constraint_met)

    if not comparison:
        raise RuntimeError("No candidate model was trained.")

    # Prefer candidates meeting the FPR constraint.
    eligible_models = [
        name for name, result in comparison.items()
        if result["fpr_constraint_met"]
    ]

    selection_pool = eligible_models or list(comparison)

    best_model_name = max(
        selection_pool,
        key=lambda name: (
            comparison[name]["validation_f1"],
            comparison[name]["validation_recall"],
        ),
    )

    best_model = trained_models[best_model_name]
    best_result = comparison[best_model_name]
    best_threshold = best_result["selected_threshold"]

    print("\n========== SELECTED CANDIDATE ==========")
    print("Algorithm:", best_model_name)
    print("Threshold:", best_threshold)
    print("Validation F1:", best_result["validation_f1"])
    print("Validation FPR:", best_result["validation_fpr"])
    print("FPR constraint met:", best_result["fpr_constraint_met"])

    # --------------------------------------------------------
    # Final held-out test evaluation
    # --------------------------------------------------------

    print("\n========== HELD-OUT TEST EVALUATION ==========")

    metrics = evaluate_model(
        model=best_model,
        x_test=x_test,
        y_test=y_test,
        output_path=METRICS_PATH,
        threshold=best_threshold,
    )

    test_probabilities = get_phishing_probabilities(
        best_model,
        x_test,
    )

    test_predictions = (
        test_probabilities >= best_threshold
    ).astype(int)

    test_fpr, tn, fp, fn, tp = calculate_fpr(
        y_test,
        test_predictions,
    )

    metrics["false_positive_rate"] = test_fpr
    metrics["test_confusion_matrix"] = {
        "tn": tn,
        "fp": fp,
        "fn": fn,
        "tp": tp,
    }

    metrics["selected_model"] = best_model_name
    metrics["selected_threshold"] = best_threshold
    metrics["test_domain_groups"] = len(test_groups)
    metrics["training_domain_groups"] = len(train_groups)
    metrics["validation_domain_groups"] = len(validation_groups)
    metrics["fpr_constraint"] = MAX_VALIDATION_FPR
    metrics["validation_fpr_constraint_met"] = (
        best_result["fpr_constraint_met"]
    )

    metrics["experiment"] = "PhishGuard model v2 candidate"
    metrics["production_model_modified"] = False

    METRICS_PATH.write_text(
        json.dumps(metrics, indent=2),
        encoding="utf-8",
    )

    # --------------------------------------------------------
    # Save comparison report
    # --------------------------------------------------------

    comparison_output = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "dataset": str(DATASET_PATH),
        "selection_metric": "validation_f1_with_fpr_constraint",
        "maximum_validation_fpr": MAX_VALIDATION_FPR,
        "selected_model": best_model_name,
        "models": comparison,
        "production_model_modified": False,
    }

    COMPARISON_PATH.write_text(
        json.dumps(comparison_output, indent=2),
        encoding="utf-8",
    )

    # --------------------------------------------------------
    # Save candidate artifact separately
    # --------------------------------------------------------

    feature_names = (
        best_model.named_steps["vectorizer"]
        .get_feature_names_out()
        .tolist()
    )

    artifact = {
        "model": best_model,
        "version": "2.0.0-candidate",
        "algorithm": best_model_name,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "feature_names": feature_names,
        "threshold": float(best_threshold),
        "training_samples": len(x_train),
        "validation_samples": len(x_validation),
        "test_samples": len(x_test),
        "label_mapping": {
            "legitimate": 0,
            "phishing": 1,
        },
        "selection_metric": "validation_f1_with_fpr_constraint",
        "test_metrics": metrics,
        "experiment": "PhishGuard model v2 candidate",
    }

    joblib.dump(artifact, MODEL_PATH)

    metadata = {
        key: value
        for key, value in artifact.items()
        if key not in {"model", "feature_names"}
    }

    metadata["feature_names"] = feature_names

    MODEL_PATH.with_suffix(".json").write_text(
        json.dumps(metadata, indent=2),
        encoding="utf-8",
    )

    print("\n========== EXPERIMENT COMPLETED ==========")
    print("Candidate model:", MODEL_PATH)
    print("Candidate metadata:", MODEL_PATH.with_suffix(".json"))
    print("Candidate metrics:", METRICS_PATH)
    print("Candidate comparison:", COMPARISON_PATH)
    print("Production model modified: False")

    print("\nFinal test metrics:")
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
