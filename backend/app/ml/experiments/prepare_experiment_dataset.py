import csv
import json
from collections import Counter
from pathlib import Path

from app.ml.dataset import normalize_url
from app.ml.domain import get_hostname, get_registered_domain


BASE_DIR = Path(__file__).resolve().parents[3]

SOURCE_PATH = (
    BASE_DIR
    / "data"
    / "processed"
    / "phiusiil_url_only.csv"
)

CONTRADICTIONS_PATH = (
    BASE_DIR
    / "data"
    / "evaluation"
    / "url_label_contradictions.csv"
)

OUTPUT_DIR = (
    BASE_DIR
    / "data"
    / "processed"
    / "experiments"
)

OUTPUT_PATH = OUTPUT_DIR / "phiusiil_candidate_v2.csv"

REPORT_PATH = OUTPUT_DIR / "candidate_v2_report.json"


def load_quarantined_urls():
    if not CONTRADICTIONS_PATH.exists():
        raise FileNotFoundError(
            f"Contradiction file not found: {CONTRADICTIONS_PATH}"
        )

    quarantined = set()

    with CONTRADICTIONS_PATH.open(
        encoding="utf-8-sig",
        newline=""
    ) as file:
        reader = csv.DictReader(file)

        if not reader.fieldnames or "url" not in reader.fieldnames:
            raise ValueError(
                "Contradiction CSV must contain a url column."
            )

        for row in reader:
            quarantined.add(normalize_url(row["url"]))

    return quarantined


def prepare():
    if not SOURCE_PATH.exists():
        raise FileNotFoundError(
            f"Processed source dataset not found: {SOURCE_PATH}"
        )

    quarantined_urls = load_quarantined_urls()

    total_rows = 0
    removed_rows = 0
    invalid_rows = 0
    duplicate_rows = 0

    seen_urls = set()
    class_counts = Counter()
    domain_groups = set()

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    with SOURCE_PATH.open(
        encoding="utf-8-sig",
        newline=""
    ) as source, OUTPUT_PATH.open(
        "w",
        encoding="utf-8",
        newline=""
    ) as destination:

        reader = csv.DictReader(source)

        required = {"url", "label"}

        if not reader.fieldnames or not required.issubset(
            set(reader.fieldnames)
        ):
            raise ValueError(
                "Source CSV must contain url and label."
            )

        writer = csv.DictWriter(
            destination,
            fieldnames=["url", "label", "source"]
        )

        writer.writeheader()

        for row in reader:
            total_rows += 1

            try:
                url = normalize_url(row["url"])
                label = int(row["label"])

                if label not in (0, 1):
                    raise ValueError("Invalid label.")

                hostname = get_hostname(url)
                registered_domain = get_registered_domain(hostname)

            except (ValueError, TypeError, KeyError):
                invalid_rows += 1
                continue

            if url in quarantined_urls:
                removed_rows += 1
                continue

            if url in seen_urls:
                duplicate_rows += 1
                continue

            seen_urls.add(url)

            writer.writerow({
                "url": url,
                "label": label,
                "source": "PhiUSIIL",
            })

            class_counts[label] += 1
            domain_groups.add(registered_domain)

    if not class_counts or set(class_counts) != {0, 1}:
        raise ValueError(
            "Candidate dataset must contain both classes."
        )

    report = {
        "experiment": "PhishGuard model v2 candidate",
        "source_dataset": str(SOURCE_PATH),
        "contradiction_source": str(CONTRADICTIONS_PATH),
        "output_dataset": str(OUTPUT_PATH),
        "input_rows": total_rows,
        "quarantined_url_rows": removed_rows,
        "invalid_rows": invalid_rows,
        "duplicate_rows": duplicate_rows,
        "final_rows": sum(class_counts.values()),
        "legitimate_records": class_counts[0],
        "phishing_records": class_counts[1],
        "unique_registered_domains": len(domain_groups),
        "quarantined_unique_urls": len(quarantined_urls),
        "label_mapping": {
            "0": "legitimate",
            "1": "phishing",
        },
        "tranco_included": False,
        "production_model_modified": False,
    }

    REPORT_PATH.write_text(
        json.dumps(report, indent=2),
        encoding="utf-8",
    )

    print("\n========== EXPERIMENT DATASET SUMMARY ==========")

    for key, value in report.items():
        print(f"{key}: {value}")

    print("\nCandidate dataset:", OUTPUT_PATH)
    print("Preparation report:", REPORT_PATH)


if __name__ == "__main__":
    prepare()
