
import json
from collections import Counter
from pathlib import Path
from urllib.parse import urlsplit

import pandas as pd
import tldextract

from app.ml.dataset import normalize_url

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

DOMAIN_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    include_psl_private_domains=True,
)

REQUIRED_COLUMNS = {"URL", "label", "Domain"}



def get_hostname(url: str) -> str:
    """Extract a normalized hostname from an HTTP(S) URL."""
    return (urlsplit(url).hostname or "").lower().rstrip(".")


def get_registered_domain(hostname: str) -> str:
    """
    Return the registrable domain using the Public Suffix List.

    Examples:
        login.example.com -> example.com
        example.co.uk -> example.co.uk

    IP addresses and unknown suffixes fall back to the hostname.
    """
    extracted = DOMAIN_EXTRACTOR(hostname)

    registered = extracted.top_domain_under_public_suffix

    return registered or hostname


def prepare_dataset():
    if not INPUT_PATH.exists():
        raise FileNotFoundError(
            f"Input dataset not found: {INPUT_PATH}"
        )

    print("Loading PhiUSIIL dataset...")

    dataframe = pd.read_csv(INPUT_PATH)

    missing_columns = REQUIRED_COLUMNS - set(dataframe.columns)

    if missing_columns:
        raise ValueError(
            f"Required columns missing: {sorted(missing_columns)}"
        )

    original_count = len(dataframe)

    dataframe["label"] = pd.to_numeric(
        dataframe["label"],
        errors="raise",
    )

    if not dataframe["label"].isin([0, 1]).all():
        raise ValueError("Unexpected label values found.")

    dataframe["label"] = (
        1 - dataframe["label"].astype(int)
    )

   
    normalized_urls = []
    invalid_rows = 0

    for raw_url in dataframe["URL"]:
        try:
            if not isinstance(raw_url, str):
                raise ValueError("URL must be a string.")

            normalized = normalize_url(raw_url)

            hostname = get_hostname(normalized)

            if not hostname:
                raise ValueError("Missing hostname.")

          
            parsed = urlsplit(normalized)

            if parsed.username is not None or parsed.password is not None:
                raise ValueError("URL contains credentials.")

            normalized_urls.append(normalized)

        except (ValueError, TypeError, UnicodeError):
            normalized_urls.append(None)
            invalid_rows += 1

    dataframe["normalized_url"] = normalized_urls

    dataframe = dataframe.dropna(
        subset=["normalized_url"]
    ).copy()

    
    dataframe["hostname"] = dataframe[
        "normalized_url"
    ].apply(get_hostname)

    dataframe["registered_domain"] = dataframe[
        "hostname"
    ].apply(get_registered_domain)

  
    labels_per_domain = dataframe.groupby(
        "registered_domain"
    )["label"].nunique()

    conflicting_domains = set(
        labels_per_domain[
            labels_per_domain > 1
        ].index
    )

    conflicting_rows = int(
        dataframe["registered_domain"].isin(
            conflicting_domains
        ).sum()
    )

    conflict_examples = sorted(
        conflicting_domains
    )[:100]
  
    dataframe = dataframe[
        ~dataframe["registered_domain"].isin(
            conflicting_domains
        )
    ].copy()


    duplicate_urls = int(
        dataframe["normalized_url"].duplicated().sum()
    )

    dataframe = dataframe.drop_duplicates(
        subset=["normalized_url"],
        keep="first",
    ).copy()


    output = pd.DataFrame({
        "url": dataframe["normalized_url"],
        "label": dataframe["label"].astype(int),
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
            "Both PhishGuard classes must remain after preparation."
        )

    OUTPUT_DIR.mkdir(
        parents=True,
        exist_ok=True,
    )

    output.to_csv(
        OUTPUT_PATH,
        index=False,
    )


    class_counts = Counter(
        output["label"].tolist()
    )

    domain_counts = dataframe.groupby(
        "registered_domain"
    )["label"].nunique()

    report = {
        "source": "PhiUSIIL",
        "input_file": str(INPUT_PATH),
        "output_file": str(OUTPUT_PATH),
        "original_rows": original_count,
        "invalid_url_rows": invalid_rows,
        "conflicting_registered_domains": len(
            conflicting_domains
        ),
        "rows_removed_due_to_conflicting_domains": (
            conflicting_rows
        ),
        "conflicting_domain_examples": conflict_examples,
        "duplicate_urls_removed": duplicate_urls,
        "prepared_rows": len(output),
        "legitimate_records": int(class_counts.get(0, 0)),
        "phishing_records": int(class_counts.get(1, 0)),
        "unique_registered_domains": int(
            dataframe["registered_domain"].nunique()
        ),
        "label_mapping": {
            "original_0": "phishing",
            "original_1": "legitimate",
            "phishguard_0": "legitimate",
            "phishguard_1": "phishing",
        },
        "feature_strategy": (
            "URL-only features will be extracted later "
            "using PhishGuard features.py."
        ),
    }

    REPORT_PATH.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    print("\n========== PREPARATION SUMMARY ==========")

    print("Original rows:", original_count)
    print("Invalid URLs:", invalid_rows)

    print(
        "Conflicting registered domains:",
        len(conflicting_domains),
    )

    print(
        "Rows removed for domain conflicts:",
        conflicting_rows,
    )

    print("Duplicate URLs removed:", duplicate_urls)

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
        dataframe["registered_domain"].nunique(),
    )

    print("\nDataset saved:", OUTPUT_PATH)
    print("Report saved:", REPORT_PATH)


if __name__ == "__main__":
    prepare_dataset()
