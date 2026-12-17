
from collections import Counter
from datetime import datetime, timezone
from pathlib import Path
import json
import warnings

import joblib
from sklearn.ensemble import RandomForestClassifier
from sklearn.exceptions import UndefinedMetricWarning
from sklearn.feature_extraction import DictVectorizer
from sklearn.linear_model import LogisticRegression
from sklearn.metrics import f1_score
from sklearn.model_selection import GroupShuffleSplit
from sklearn.pipeline import Pipeline

from app.ml.dataset import load_dataset
from app.ml.evaluate import evaluate_model

 
BASE_DIR = Path(__file__).resolve().parents[2]

DATASET_PATH = BASE_DIR / "data" / "raw" / "urls.csv"
MODEL_DIR = BASE_DIR / "artifacts" / "models"
METRICS_DIR = BASE_DIR / "artifacts" / "evaluation"

MODEL_PATH = MODEL_DIR / "phishguard_model.joblib"
METRICS_PATH = METRICS_DIR / "metrics.json"
COMPARISON_PATH = METRICS_DIR / "model_comparison.json"

RANDOM_STATE = 42
TEST_SIZE = 0.20
VALIDATION_SIZE = 0.20

warnings.filterwarnings("ignore", category=UndefinedMetricWarning)


def make_pipeline(classifier):
    """Build a pipeline that vectorizes URL features and trains a classifier."""
    return Pipeline([
        ("vectorizer", DictVectorizer(sparse=True)),
        ("classifier", classifier),
    ])


def build_candidates():
    """Return the algorithms to compare."""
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

    # XGBoost is optional. If unavailable, the other candidates still run.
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
        print("XGBoost is unavailable. Skipping it.")

    return candidates


def create_group_split(features, labels, groups, test_size, seed):
    """
    Split by domain group, not individual URL.

    Returns train and holdout indices, with both classes represented
    in each partition.
    """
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
        "Could not create a domain-separated split containing both classes. "
        "Collect more diverse domains for both legitimate and phishing URLs."
    )


def create_train_validation_test_split(features, labels, groups):
    """
    Create three independent domain-separated sets:
    60% training, 20% validation, 20% testing approximately.
    """
    if len(set(groups)) < 10:
        raise ValueError(
            "At least 10 distinct domain groups are recommended for this "
            "three-way split. Collect more diverse domains before training."
        )

    # First isolate the final test domains.
    train_validation_indices, test_indices = create_group_split(
        features,
        labels,
        groups,
        test_size=TEST_SIZE,
        seed=RANDOM_STATE,
    )

    # Split the remaining domains into training and validation.
    remaining_features = [features[i] for i in train_validation_indices]
    remaining_labels = [labels[i] for i in train_validation_indices]
    remaining_groups = [groups[i] for i in train_validation_indices]

    relative_validation_size = VALIDATION_SIZE / (1.0 - TEST_SIZE)

    relative_train_indices, relative_validation_indices = create_group_split(
        remaining_features,
        remaining_labels,
        remaining_groups,
        test_size=relative_validation_size,
        seed=RANDOM_STATE + 1,
    )

    train_indices = [
        train_validation_indices[i] for i in relative_train_indices
    ]
    validation_indices = [
        train_validation_indices[i] for i in relative_validation_indices
    ]

    return train_indices, validation_indices, test_indices


def get_positive_probabilities(model, features):
    """Return model probabilities for the phishing class (label 1)."""
    classifier = model.named_steps["classifier"]
    probabilities = model.predict_proba(features)
    class_positions = list(classifier.classes_)

    if 1 not in class_positions:
        raise ValueError("The trained model does not contain phishing class 1.")

    return probabilities[:, class_positions.index(1)]


def select_threshold(model, validation_features, validation_labels):
    """
    Select a threshold using validation data only.
    The final test data is never used for threshold selection.
    """
    probabilities = get_positive_probabilities(model, validation_features)

    best_threshold = 0.50
    best_f1 = -1.0

    for threshold_step in range(20, 81, 5):
        threshold = threshold_step / 100
        predictions = (probabilities >= threshold).astype(int)

        score = f1_score(
            validation_labels,
            predictions,
            zero_division=0,
        )

        if score > best_f1:
            best_f1 = score
            best_threshold = threshold

    return best_threshold, best_f1


def main():
    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Dataset not found: {DATASET_PATH}\n"
            "Create backend/data/raw/urls.csv with url,label columns first."
        )

    rows = load_dataset(DATASET_PATH)

    if not rows:
        raise ValueError("The dataset contains no usable URL records.")

    features = [row["features"] for row in rows]
    labels = [row["label"] for row in rows]
    groups = [row["domain_group"] for row in rows]

    print("\n========== DATASET ==========")
    print("Total samples:", len(rows))
    print("Class distribution:", dict(Counter(labels)))
    print("Unique domain groups:", len(set(groups)))

    if set(labels) != {0, 1}:
        raise ValueError(
            "Dataset must contain both classes: 0=legitimate and 1=phishing."
        )

    train_indices, validation_indices, test_indices = (
        create_train_validation_test_split(features, labels, groups)
    )

    x_train = [features[i] for i in train_indices]
    y_train = [labels[i] for i in train_indices]

    x_validation = [features[i] for i in validation_indices]
    y_validation = [labels[i] for i in validation_indices]

    x_test = [features[i] for i in test_indices]
    y_test = [labels[i] for i in test_indices]

    print("\n========== SPLIT ==========")
    print("Training samples:", len(x_train))
    print("Validation samples:", len(x_validation))
    print("Test samples:", len(x_test))

    candidates = build_candidates()
    comparison_results = {}
    trained_models = {}

    print("\n========== MODEL COMPARISON ==========")

    for model_name, classifier in candidates.items():
        print(f"\nTraining {model_name}...")

        model = make_pipeline(classifier)
        model.fit(x_train, y_train)

        threshold, validation_f1 = select_threshold(
            model,
            x_validation,
            y_validation,
        )

        trained_models[model_name] = model

        comparison_results[model_name] = {
            "validation_f1": round(float(validation_f1), 4),
            "selected_threshold": float(threshold),
            "training_samples": len(x_train),
            "validation_samples": len(x_validation),
        }

        print("Validation F1:", round(float(validation_f1), 4))
        print("Selected threshold:", threshold)

    # Choose the best validation F1. Alphabetical name breaks exact ties.
    best_model_name = max(
        comparison_results,
        key=lambda name: (
            comparison_results[name]["validation_f1"],
            name,
        ),
    )

    best_model = trained_models[best_model_name]
    best_threshold = comparison_results[best_model_name][
        "selected_threshold"
    ]

    print("\n========== SELECTED MODEL ==========")
    print("Selected algorithm:", best_model_name)
    print("Validation F1:", comparison_results[best_model_name]["validation_f1"])

    # Evaluate only once on the untouched test domains.
    print("\n========== FINAL HELD-OUT TEST ==========")

    test_probabilities = get_positive_probabilities(best_model, x_test)
    test_predictions = (test_probabilities >= best_threshold).astype(int)

    # evaluate_model should calculate precision, recall, F1,
    # accuracy and confusion matrix.
    metrics = evaluate_model(
        best_model,
        x_test,
        y_test,
        METRICS_PATH,
    )

    # Ensure the report uses the threshold selected on validation data.
    from sklearn.metrics import (
        accuracy_score,
        confusion_matrix,
        precision_score,
        recall_score,
    )

    metrics["selected_model"] = best_model_name
    metrics["threshold"] = float(best_threshold)
    metrics["accuracy_at_selected_threshold"] = float(
        accuracy_score(y_test, test_predictions)
    )
    metrics["precision_at_selected_threshold"] = float(
        precision_score(y_test, test_predictions, zero_division=0)
    )
    metrics["recall_at_selected_threshold"] = float(
        recall_score(y_test, test_predictions, zero_division=0)
    )
    metrics["f1_at_selected_threshold"] = float(
        f1_score(y_test, test_predictions, zero_division=0)
    )
    metrics["confusion_matrix_at_selected_threshold"] = (
        confusion_matrix(y_test, test_predictions, labels=[0, 1]).tolist()
    )
    metrics["test_samples"] = len(y_test)
    metrics["test_domain_groups"] = len(
        {groups[i] for i in test_indices}
    )

    METRICS_DIR.mkdir(parents=True, exist_ok=True)
    METRICS_PATH.write_text(
        json.dumps(metrics, indent=2),
        encoding="utf-8",
    )

    comparison_output = {
        "created_at": datetime.now(timezone.utc).isoformat(),
        "selection_metric": "validation_f1",
        "selected_model": best_model_name,
        "models": comparison_results,
    }

    COMPARISON_PATH.write_text(
        json.dumps(comparison_output, indent=2),
        encoding="utf-8",
    )

    # Store the final selected model and its metadata.
    artifact = {
        "model": best_model,
        "version": "1.0.0",
        "algorithm": best_model_name,
        "trained_at": datetime.now(timezone.utc).isoformat(),
        "feature_names": (
            best_model.named_steps["vectorizer"]
            .get_feature_names_out()
            .tolist()
        ),
        "threshold": float(best_threshold),
        "training_samples": len(x_train),
        "validation_samples": len(x_validation),
        "test_samples": len(x_test),
        "label_mapping": {
            "legitimate": 0,
            "phishing": 1,
        },
        "selection_metric": "validation_f1",
        "test_metrics": metrics,
    }

    MODEL_DIR.mkdir(parents=True, exist_ok=True)
    joblib.dump(artifact, MODEL_PATH)

    metadata = {
        key: value
        for key, value in artifact.items()
        if key not in {"model", "feature_names"}
    }
    metadata["feature_names"] = artifact["feature_names"]

    MODEL_PATH.with_suffix(".json").write_text(
        json.dumps(metadata, indent=2),
        encoding="utf-8",
    )

    print("\n========== TRAINING COMPLETED ==========")
    print("Selected model:", best_model_name)
    print("Model artifact:", MODEL_PATH)
    print("Test metrics:", METRICS_PATH)
    print("Model comparison:", COMPARISON_PATH)
    print(json.dumps(metrics, indent=2))


if __name__ == "__main__":
    main()
