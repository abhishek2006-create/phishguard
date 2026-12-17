import json
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd

from app.ml.dataset import normalize_url
from app.ml.domain import get_hostname, get_registered_domain


# ---------------------------------------------------------
# PATH CONFIGURATION
# ---------------------------------------------------------

BASE_DIR = Path(__file__).resolve().parents[2]

INPUT_PATH = (
    BASE_DIR
    / "data"
    / "raw"
    / "PhiUSIIL_Phishing_URL_Dataset.csv"
)

OUTPUT_DIR = BASE_DIR / "data" / "processed"

OUTPUT_PATH = OUTPUT_DIR / "phiusiil_url_only.csv"

REPORT_PATH = OUTPUT_DIR / "phiusiil_preparation_report.json"


# ---------------------------------------------------------
# DOMAIN EXTRACTION CONFIGURATION
# ---------------------------------------------------------



# ---------------------------------------------------------
# DATASET CONFIGURATION
# ---------------------------------------------------------

REQUIRED_COLUMNS = {"URL", "label"}

PHISHGUARD_LABELS = {
    0: "legitimate",
    1: "phishing",
}


# ---------------------------------------------------------
# URL AND DOMAIN HELPERS
# ---------------------------------------------------------




def validate_and_normalize_url(raw_url) -> str:
    """
    Normalize a URL and reject invalid or credential-based URLs.

    Only HTTP and HTTPS URLs are accepted.
    """

    if not isinstance(raw_url, str):
        raise ValueError("URL must be a string.")

    raw_url = raw_url.strip()

    if not raw_url:
        raise ValueError("URL is empty.")

    normalized = normalize_url(raw_url)

    parsed = urlsplit(normalized)

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL contains embedded credentials.")

    # Accessing .port also validates malformed port values.
    _ = parsed.port

    hostname = parsed.hostname

    if not hostname:
        raise ValueError("URL has no hostname.")

    return normalized


# ---------------------------------------------------------
# DATASET PREPARATION
# ---------------------------------------------------------

def prepare_dataset():

    if not INPUT_PATH.exists():
        raise FileNotFoundError(
            f"Input dataset not found: {INPUT_PATH}"
        )

    print("Loading PhiUSIIL dataset...")

    dataframe = pd.read_csv(INPUT_PATH)

    # -----------------------------------------------------
    # 1. CHECK REQUIRED COLUMNS
    # -----------------------------------------------------

    missing_columns = (
        REQUIRED_COLUMNS - set(dataframe.columns)
    )

    if missing_columns:
        raise ValueError(
            f"Missing required columns: {sorted(missing_columns)}"
        )

    original_count = len(dataframe)

    print("Original records:", original_count)

    # -----------------------------------------------------
    # 2. CONVERT ORIGINAL LABELS
    # -----------------------------------------------------

    dataframe["label"] = pd.to_numeric(
        dataframe["label"],
        errors="raise",
    )

    if not dataframe["label"].isin([0, 1]).all():
        raise ValueError(
            "Unexpected labels found. Expected only 0 and 1."
        )

    # PhiUSIIL:
    # 0 = phishing
    # 1 = legitimate
    #
    # PhishGuard:
    # 0 = legitimate
    # 1 = phishing

    dataframe["label"] = (
        1 - dataframe["label"].astype(int)
    )

    # -----------------------------------------------------
    # 3. NORMALIZE AND VALIDATE URLS
    # -----------------------------------------------------

    normalized_urls = []

    invalid_url_rows = 0
    invalid_url_reasons = Counter()

    print("Normalizing and validating URLs...")

    for raw_url in dataframe["URL"]:

        try:
            normalized = validate_and_normalize_url(
                raw_url
            )

            normalized_urls.append(normalized)

        except (ValueError, TypeError, UnicodeError) as exc:

            normalized_urls.append(None)

            invalid_url_rows += 1

            invalid_url_reasons[str(exc)] += 1

    dataframe["normalized_url"] = normalized_urls

    valid_dataframe = dataframe.dropna(
        subset=["normalized_url"]
    ).copy()

    # -----------------------------------------------------
    # 4. DETECT CONFLICTING LABELS FOR IDENTICAL URLS
    # -----------------------------------------------------

    print("Checking URL-level label conflicts...")

    labels_per_url = valid_dataframe.groupby(
        "normalized_url"
    )["label"].nunique()

    conflicting_urls = set(
        labels_per_url[
            labels_per_url > 1
        ].index
    )

    conflicting_url_rows = int(
        valid_dataframe["normalized_url"].isin(
            conflicting_urls
        ).sum()
    )

    conflicting_url_examples = sorted(
        conflicting_urls
    )[:20]

    # Remove only URLs with conflicting labels.
    # Do not remove every URL belonging to a mixed-label domain.

    valid_dataframe = valid_dataframe[
        ~valid_dataframe["normalized_url"].isin(
            conflicting_urls
        )
    ].copy()

    # -----------------------------------------------------
    # 5. REMOVE SAME-LABEL DUPLICATE URLS
    # -----------------------------------------------------

    print("Removing duplicate normalized URLs...")

    duplicate_urls_removed = int(
        valid_dataframe["normalized_url"].duplicated().sum()
    )

    valid_dataframe = valid_dataframe.drop_duplicates(
        subset=["normalized_url"],
        keep="first",
    ).copy()

    # -----------------------------------------------------
    # 6. EXTRACT HOSTNAMES AND REGISTERED DOMAINS
    # -----------------------------------------------------

    print("Extracting registered domains...")

    valid_dataframe["hostname"] = (
        valid_dataframe["normalized_url"].apply(
            get_hostname
        )
    )

    valid_dataframe["registered_domain"] = (
        valid_dataframe["hostname"].apply(
            get_registered_domain
        )
    )

    # -----------------------------------------------------
    # 7. CREATE FINAL URL-ONLY DATASET
    # -----------------------------------------------------

    output = pd.DataFrame({
        "url": valid_dataframe["normalized_url"],
        "label": valid_dataframe["label"].astype(int),
        "source": "PhiUSIIL",
    })

    output = output.sort_values(
        by=["label", "url"]
    ).reset_index(drop=True)

    if output.empty:
        raise ValueError(
            "No usable records remain after preparation."
        )

    if set(output["label"].unique()) != {0, 1}:
        raise ValueError(
            "Both legitimate and phishing classes must remain."
        )

    # -----------------------------------------------------
    # 8. CALCULATE FINAL STATISTICS
    # -----------------------------------------------------

    class_counts = Counter(
        output["label"].tolist()
    )

    unique_registered_domains = (
        valid_dataframe["registered_domain"].nunique()
    )

    domains_with_both_labels = int(
        (
            valid_dataframe.groupby("registered_domain")[
                "label"
            ].nunique() > 1
        ).sum()
    )

    # -----------------------------------------------------
    # 9. VERIFY ROW ACCOUNTING
    # -----------------------------------------------------

    expected_prepared_rows = (
        original_count
        - invalid_url_rows
        - conflicting_url_rows
        - duplicate_urls_removed
    )

    if len(output) != expected_prepared_rows:
        raise RuntimeError(
            "Row accounting mismatch: "
            f"expected {expected_prepared_rows}, "
            f"got {len(output)}."
        )

    # -----------------------------------------------------
    # 10. SAVE PROCESSED DATASET
    # -----------------------------------------------------

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    output.to_csv(
        OUTPUT_PATH,
        index=False,
    )

    # -----------------------------------------------------
    # 11. CREATE PREPARATION REPORT
    # -----------------------------------------------------

    report = {
        "source": "PhiUSIIL",

        "input_file": str(INPUT_PATH),

        "output_file": str(OUTPUT_PATH),

        "original_rows": original_count,

        "invalid_url_rows": invalid_url_rows,

        "invalid_url_reasons": dict(
            invalid_url_reasons
        ),

        "conflicting_normalized_urls": len(
            conflicting_urls
        ),

        "rows_removed_due_to_url_label_conflicts": (
            conflicting_url_rows
        ),

        "conflicting_url_examples": (
            conflicting_url_examples
        ),

        "duplicate_urls_removed": (
            duplicate_urls_removed
        ),

        "prepared_rows": len(output),

        "legitimate_records": int(
            class_counts.get(0, 0)
        ),

        "phishing_records": int(
            class_counts.get(1, 0)
        ),

        "unique_registered_domains": int(
            unique_registered_domains
        ),

        "registered_domains_with_both_labels": (
            domains_with_both_labels
        ),

        "label_mapping": {
            "original_0": "phishing",
            "original_1": "legitimate",
            "phishguard_0": "legitimate",
            "phishguard_1": "phishing",
        },

        "domain_grouping": {
            "method": "Public Suffix List",
            "private_suffixes_enabled": True,
            "mixed_label_domains_removed": False,
        },

        "feature_strategy": (
            "URL-only features will be extracted "
            "using PhishGuard features.py."
        ),

        "row_accounting": {
            "original_rows": original_count,
            "invalid_rows_removed": invalid_url_rows,
            "conflicting_url_rows_removed": (
                conflicting_url_rows
            ),
            "duplicate_rows_removed": (
                duplicate_urls_removed
            ),
            "final_rows": len(output),
            "accounting_verified": True,
        },
    }

    REPORT_PATH.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    # -----------------------------------------------------
    # 12. DISPLAY SUMMARY
    # -----------------------------------------------------

    print("\n========== PREPARATION SUMMARY ==========")

    print("Original rows:", original_count)

    print("Invalid URL rows:", invalid_url_rows)

    print(
        "Conflicting normalized URLs:",
        len(conflicting_urls),
    )

    print(
        "Rows removed due to URL label conflicts:",
        conflicting_url_rows,
    )

    print(
        "Duplicate URLs removed:",
        duplicate_urls_removed,
    )

    print("Prepared rows:", len(output))

    print(
        "Class distribution:",
        {
            "legitimate (0)": class_counts.get(0, 0),
            "phishing (1)": class_counts.get(1, 0),
        },
    )

    print(
        "Unique registered domains:",
        unique_registered_domains,
    )

    print(
        "Domains containing both labels:",
        domains_with_both_labels,
    )

    print(
        "\nRow accounting verified:",
        len(output) == expected_prepared_rows,
    )

    print("\nDataset saved:", OUTPUT_PATH)

    print("Report saved:", REPORT_PATH)


if __name__ == "__main__":
    prepare_dataset()
