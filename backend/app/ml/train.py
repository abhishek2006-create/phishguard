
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


# ============================================================
# CONFIGURATION
# ============================================================

BASE_DIR = Path(__file__).resolve().parents[2]

# Use the prepared, cleaned, URL-only PhiUSIIL dataset.
DATASET_PATH = (
    BASE_DIR
    / "data"
    / "processed"
    / "phiusiil_url_only.csv"
)

MODEL_DIR = BASE_DIR / "artifacts" / "models"
METRICS_DIR = BASE_DIR / "artifacts" / "evaluation"

MODEL_PATH = MODEL_DIR / "phishguard_model.joblib"
METRICS_PATH = METRICS_DIR / "metrics.json"
COMPARISON_PATH = METRICS_DIR / "model_comparison.json"

RANDOM_STATE = 42

TEST_SIZE = 0.20
VALIDATION_SIZE = 0.20

warnings.filterwarnings(
    "ignore",
    category=UndefinedMetricWarning,
)


# ============================================================
# MODEL PIPELINE
# ============================================================

def make_pipeline(classifier):
    """Build a pipeline that vectorizes URL features and trains a classifier."""

    return Pipeline([
        ("vectorizer", DictVectorizer(sparse=True)),
        ("classifier", classifier),
    ])


# ============================================================
# MODEL CANDIDATES
# ============================================================

def build_candidates():
    """Return the machine-learning algorithms to compare."""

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

    # XGBoost is optional.
    # If it is not installed, the other models will still run.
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


# ============================================================
# DOMAIN-BASED DATA SPLITTING
# ============================================================

def create_group_split(
    features,
    labels,
    groups,
    test_size,
    seed,
):
    """
    Split records by registered domain.

    Both partitions must contain legitimate and phishing samples.
    """

    splitter = GroupShuffleSplit(
        n_splits=100,
        test_size=test_size,
        random_state=seed,
    )

    for train_indices, holdout_indices in splitter.split(
        features,
        labels,
        groups,
    ):
        train_classes = {
            labels[i] for i in train_indices
        }

        holdout_classes = {
            labels[i] for i in holdout_indices
        }

        if (
            train_classes == {0, 1}
            and holdout_classes == {0, 1}
        ):
            return train_indices, holdout_indices

    raise ValueError(
        "Could not create a domain-separated split containing both classes. "
        "Collect more diverse domains for both legitimate and phishing URLs."
    )


def create_train_validation_test_split(
    features,
    labels,
    groups,
):
    """
    Create approximately:
        60% training
        20% validation
        20% testing

    Registered domains cannot appear in multiple partitions.
    """

    unique_groups = set(groups)

    if len(unique_groups) < 10:
        raise ValueError(
            "At least 10 distinct registered-domain groups are required "
            "for this three-way split."
        )

    # First reserve the final test domains.
    train_validation_indices, test_indices = create_group_split(
        features,
        labels,
        groups,
        test_size=TEST_SIZE,
        seed=RANDOM_STATE,
    )

    # Split the remaining records into training and validation.
    remaining_features = [
        features[i] for i in train_validation_indices
    ]

    remaining_labels = [
        labels[i] for i in train_validation_indices
    ]

    remaining_groups = [
        groups[i] for i in train_validation_indices
    ]

    relative_validation_size = (
        VALIDATION_SIZE / (1.0 - TEST_SIZE)
    )

    relative_train_indices, relative_validation_indices = (
        create_group_split(
            remaining_features,
            remaining_labels,
            remaining_groups,
            test_size=relative_validation_size,
            seed=RANDOM_STATE + 1,
        )
    )

    train_indices = [
        train_validation_indices[i]
        for i in relative_train_indices
    ]

    validation_indices = [
        train_validation_indices[i]
        for i in relative_validation_indices
    ]

    # Explicitly verify that no registered domain overlaps.
    train_groups = {
        groups[i] for i in train_indices
    }

    validation_groups = {
        groups[i] for i in validation_indices
    }

    test_groups = {
        groups[i] for i in test_indices
    }

    if train_groups & validation_groups:
        raise RuntimeError(
            "Domain leakage detected between training and validation."
        )

    if train_groups & test_groups:
        raise RuntimeError(
            "Domain leakage detected between training and testing."
        )

    if validation_groups & test_groups:
        raise RuntimeError(
            "Domain leakage detected between validation and testing."
        )

    return (
        train_indices,
        validation_indices,
        test_indices,
    )


# ============================================================
# PHISHING PROBABILITIES
# ============================================================

def get_positive_probabilities(model, features):
    """
    Return model probabilities for phishing class 1.
    """

    classifier = model.named_steps["classifier"]

    probabilities = model.predict_proba(features)

    class_positions = list(classifier.classes_)

    if 1 not in class_positions:
        raise ValueError(
            "The trained model does not contain phishing class 1."
        )

    return probabilities[:, class_positions.index(1)]


# ============================================================
# THRESHOLD SELECTION
# ============================================================

def select_threshold(
    model,
    validation_features,
    validation_labels,
):
    """
    Select a classification threshold using validation data only.

    Never use the test set to select a threshold.
    """

    probabilities = get_positive_probabilities(
        model,
        validation_features,
    )

    best_threshold = 0.50
    best_f1 = -1.0

    for threshold_step in range(20, 81, 5):

        threshold = threshold_step / 100

        predictions = (
            probabilities >= threshold
        ).astype(int)

        score = f1_score(
            validation_labels,
            predictions,
            zero_division=0,
        )

        if score > best_f1:
            best_f1 = score
            best_threshold = threshold

    return best_threshold, best_f1


# ============================================================
# MAIN TRAINING WORKFLOW
# ============================================================

def main():

    # --------------------------------------------------------
    # 1. Verify dataset
    # --------------------------------------------------------

    if not DATASET_PATH.exists():
        raise FileNotFoundError(
            f"Prepared dataset not found:\n{DATASET_PATH}\n\n"
            "Run prepare_dataset.py first and ensure that "
            "phiusiil_url_only.csv exists in data/processed/."
        )

    print("\n========== LOADING DATASET ==========")

    rows = load_dataset(DATASET_PATH)

    if not rows:
        raise ValueError(
            "The dataset contains no usable URL records."
        )

    features = [
        row["features"] for row in rows
    ]

    labels = [
        row["label"] for row in rows
    ]

    groups = [
        row["domain_group"] for row in rows
    ]

    print("\n========== DATASET SUMMARY ==========")

    print("Dataset:", DATASET_PATH)
    print("Total samples:", len(rows))
    print("Class distribution:", dict(Counter(labels)))
    print("Unique registered domains:", len(set(groups)))

    if set(labels) != {0, 1}:
        raise ValueError(
            "Dataset must contain both classes: "
            "0=legitimate and 1=phishing."
        )

    # --------------------------------------------------------
    # 2. Split dataset by registered domain
    # --------------------------------------------------------

    (
        train_indices,
        validation_indices,
        test_indices,
    ) = create_train_validation_test_split(
        features,
        labels,
        groups,
    )

    x_train = [
        features[i] for i in train_indices
    ]

    y_train = [
        labels[i] for i in train_indices
    ]

    x_validation = [
        features[i] for i in validation_indices
    ]

    y_validation = [
        labels[i] for i in validation_indices
    ]

    x_test = [
        features[i] for i in test_indices
    ]

    y_test = [
        labels[i] for i in test_indices
    ]

    train_groups = {
        groups[i] for i in train_indices
    }

    validation_groups = {
        groups[i] for i in validation_indices
    }

    test_groups = {
        groups[i] for i in test_indices
    }

    print("\n========== DATA SPLIT ==========")

    print(
        "Training samples:",
        len(x_train),
        "| Domains:",
        len(train_groups),
        "| Classes:",
        dict(Counter(y_train)),
    )

    print(
        "Validation samples:",
        len(x_validation),
        "| Domains:",
        len(validation_groups),
        "| Classes:",
        dict(Counter(y_validation)),
    )

    print(
        "Test samples:",
        len(x_test),
        "| Domains:",
        len(test_groups),
        "| Classes:",
        dict(Counter(y_test)),
    )

    print("\nDomain overlap verification:")

    print("Training / validation:", len(train_groups & validation_groups))
    print("Training / testing:", len(train_groups & test_groups))
    print("Validation / testing:", len(validation_groups & test_groups))

    # --------------------------------------------------------
    # 3. Build and train candidate models
    # --------------------------------------------------------

    candidates = build_candidates()

    comparison_results = {}
    trained_models = {}

    print("\n========== MODEL COMPARISON ==========")

    for model_name, classifier in candidates.items():

        print(f"\nTraining {model_name}...")

        model = make_pipeline(classifier)

        model.fit(
            x_train,
            y_train,
        )

        # Threshold selection uses validation data only.
        threshold, validation_f1 = select_threshold(
            model,
            x_validation,
            y_validation,
        )

        trained_models[model_name] = model

        comparison_results[model_name] = {
            "validation_f1": round(
                float(validation_f1),
                4,
            ),

            "selected_threshold": float(threshold),

            "training_samples": len(x_train),

            "validation_samples": len(x_validation),
        }

        print(
            "Validation F1:",
            round(float(validation_f1), 4),
        )

        print(
            "Selected threshold:",
            threshold,
        )

    if not comparison_results:
        raise RuntimeError(
            "No candidate models were successfully trained."
        )

    # --------------------------------------------------------
    # 4. Select best model using validation F1
    # --------------------------------------------------------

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

    print(
        "Validation F1:",
        comparison_results[best_model_name]["validation_f1"],
    )

    print(
        "Selected threshold:",
        best_threshold,
    )

    # --------------------------------------------------------
    # 5. Evaluate once on untouched test data
    # --------------------------------------------------------

    print("\n========== FINAL HELD-OUT TEST ==========")

    metrics = evaluate_model(
        model=best_model,
        x_test=x_test,
        y_test=y_test,
        output_path=METRICS_PATH,
        threshold=best_threshold,
    )

    # Add training metadata to the evaluator's report.
    # All classification metrics come from evaluate_model().
    metrics["selected_model"] = best_model_name

    metrics["test_domain_groups"] = len(test_groups)

    metrics["training_domain_groups"] = len(train_groups)

    metrics["validation_domain_groups"] = len(validation_groups)

    METRICS_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    METRICS_PATH.write_text(
        json.dumps(metrics, indent=2),
        encoding="utf-8",
    )

    # --------------------------------------------------------
    # 6. Save model comparison report
    # --------------------------------------------------------

    comparison_output = {
        "created_at": datetime.now(timezone.utc).isoformat(),

        "selection_metric": "validation_f1",

        "selected_model": best_model_name,

        "models": comparison_results,
    }

    COMPARISON_PATH.write_text(
        json.dumps(
            comparison_output,
            indent=2,
        ),
        encoding="utf-8",
    )

    # --------------------------------------------------------
    # 7. Save selected model artifact
    # --------------------------------------------------------

    feature_names = (
        best_model.named_steps["vectorizer"]
        .get_feature_names_out()
        .tolist()
    )

    artifact = {
        "model": best_model,

        "version": "1.0.0",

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

        "selection_metric": "validation_f1",

        "test_metrics": metrics,
    }

    MODEL_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    joblib.dump(
        artifact,
        MODEL_PATH,
    )

    # Save readable model metadata separately.
    metadata = {
        key: value
        for key, value in artifact.items()
        if key not in {"model", "feature_names"}
    }

    metadata["feature_names"] = feature_names

    MODEL_PATH.with_suffix(".json").write_text(
        json.dumps(
            metadata,
            indent=2,
        ),
        encoding="utf-8",
    )

    # --------------------------------------------------------
    # 8. Final output
    # --------------------------------------------------------

    print("\n========== TRAINING COMPLETED ==========")

    print("Selected model:", best_model_name)

    print("Model artifact:", MODEL_PATH)

    print("Model metadata:", MODEL_PATH.with_suffix(".json"))

    print("Test metrics:", METRICS_PATH)

    print("Model comparison:", COMPARISON_PATH)

    print("\nFinal test metrics:")

    print(
        json.dumps(
            metrics,
            indent=2,
        )
    )


if __name__ == "__main__":
    main()
