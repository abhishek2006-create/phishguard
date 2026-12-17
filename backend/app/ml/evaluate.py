
import json
from pathlib import Path

import numpy as np

from sklearn.metrics import (
    accuracy_score,
    average_precision_score,
    classification_report,
    confusion_matrix,
    f1_score,
    precision_score,
    recall_score,
    roc_auc_score,
)


def get_positive_probabilities(model, features):
    """
    Get probabilities for the phishing class (label 1).
    """
    if not hasattr(model, "predict_proba"):
        raise ValueError(
            "The supplied model must support predict_proba()."
        )

    probabilities = model.predict_proba(features)

    classifier = model

    # Support sklearn pipelines.
    if hasattr(model, "named_steps"):
        classifier = model.named_steps["classifier"]

    classes = list(classifier.classes_)

    if 1 not in classes:
        raise ValueError(
            "The model does not contain phishing class 1."
        )

    positive_index = classes.index(1)

    return probabilities[:, positive_index]


def evaluate_model(
    model,
    x_test,
    y_test,
    output_path: str | Path,
    threshold: float = 0.50,
):
    """
    Evaluate a binary phishing classifier.

    Labels:
        0 = legitimate
        1 = phishing

    The supplied threshold should be selected using validation
    data, never the test set.
    """
    if not 0.0 <= threshold <= 1.0:
        raise ValueError(
            "Threshold must be between 0.0 and 1.0."
        )

    if len(x_test) != len(y_test):
        raise ValueError(
            "Feature and label counts do not match."
        )

    if len(y_test) == 0:
        raise ValueError("Test dataset cannot be empty.")

    y_true = np.asarray(y_test, dtype=int)

    if not set(np.unique(y_true)).issubset({0, 1}):
        raise ValueError(
            "Labels must contain only 0 (legitimate) and 1 (phishing)."
        )

    if set(np.unique(y_true)) != {0, 1}:
        raise ValueError(
            "Test dataset must contain both classes."
        )

    # Get phishing probabilities.
    probabilities = get_positive_probabilities(
        model,
        x_test,
    )

    # Apply the threshold selected using validation data.
    predictions = (
        probabilities >= threshold
    ).astype(int)

    # Calculate confusion matrix.
    matrix = confusion_matrix(
        y_true,
        predictions,
        labels=[0, 1],
    )

    tn, fp, fn, tp = matrix.ravel()

    # Calculate classification metrics.
    accuracy = accuracy_score(
        y_true,
        predictions,
    )

    precision = precision_score(
        y_true,
        predictions,
        zero_division=0,
    )

    recall = recall_score(
        y_true,
        predictions,
        zero_division=0,
    )

    f1 = f1_score(
        y_true,
        predictions,
        zero_division=0,
    )

    # Calculate ranking metrics using probabilities,
    # not thresholded predictions.
    roc_auc = roc_auc_score(
        y_true,
        probabilities,
    )

    pr_auc = average_precision_score(
        y_true,
        probabilities,
    )

    report = {
        "threshold": float(threshold),

        "accuracy": float(accuracy),
        "precision": float(precision),
        "recall": float(recall),
        "f1": float(f1),

        "roc_auc": float(roc_auc),
        "pr_auc": float(pr_auc),

        "confusion_matrix": matrix.tolist(),

        "confusion_matrix_labels": {
            "rows": ["actual_legitimate", "actual_phishing"],
            "columns": ["predicted_legitimate", "predicted_phishing"],
        },

        "true_negatives": int(tn),
        "false_positives": int(fp),
        "false_negatives": int(fn),
        "true_positives": int(tp),

        "classification_report": classification_report(
            y_true,
            predictions,
            labels=[0, 1],
            target_names=["legitimate", "phishing"],
            output_dict=True,
            zero_division=0,
        ),

        "test_samples": int(len(y_true)),
        "actual_legitimate": int(np.sum(y_true == 0)),
        "actual_phishing": int(np.sum(y_true == 1)),
    }

    # Save evaluation report.
    output = Path(output_path)

    output.parent.mkdir(
        parents=True,
        exist_ok=True,
    )

    output.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    return report
