
import csv
from collections import defaultdict
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from app.ml.domain import get_hostname, get_registered_domain
from app.ml.features import extract_features


LABELS = {
    "phishing": 1,
    "malicious": 1,
    "1": 1,
    "legitimate": 0,
    "benign": 0,
    "0": 0,
}


def normalize_url(raw_url: str) -> str:
    """
    Normalize HTTP/HTTPS URLs consistently.

    - Lowercase scheme and hostname.
    - Remove URL fragments.
    - Add '/' when the path is empty.
    - Reject embedded credentials and invalid ports.
    """
    if not isinstance(raw_url, str):
        raise ValueError("URL must be a string.")

    raw_url = raw_url.strip()

    if not raw_url:
        raise ValueError("URL cannot be empty.")

    parsed = urlsplit(raw_url)

    scheme = parsed.scheme.lower()

    if scheme not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs are accepted.")

    if not parsed.hostname:
        raise ValueError("URL has no hostname.")

    if parsed.username is not None or parsed.password is not None:
        raise ValueError("URL contains embedded credentials.")

    # Accessing .port validates malformed port values.
    try:
        port = parsed.port
    except ValueError as exc:
        raise ValueError("URL contains an invalid port.") from exc

    hostname = parsed.hostname.lower().rstrip(".")

    if not hostname:
        raise ValueError("URL has an invalid hostname.")

    # Reconstruct the network location safely, including IPv6.
    if ":" in hostname:
        hostname = f"[{hostname}]"

    netloc = hostname

    if port is not None:
        netloc = f"{netloc}:{port}"

    return urlunsplit((
        scheme,
        netloc,
        parsed.path or "/",
        parsed.query,
        "",
    ))


def load_dataset(csv_path: str | Path) -> list[dict]:
    """
    Load a URL classification CSV.

    Required columns:
        url
        label

    Optional column:
        source

    Returns records containing:
        url
        label
        source
        domain_group
        features
    """
    path = Path(csv_path)

    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {path}")

    valid_rows = []
    invalid_rows = 0

    # First pass: normalize and validate every row.
    with path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        required = {"url", "label"}

        if not reader.fieldnames or not required.issubset(
            set(reader.fieldnames)
        ):
            raise ValueError(
                "CSV must contain url and label columns."
            )

        for line_number, row in enumerate(reader, start=2):
            try:
                url = normalize_url(row.get("url"))

                label_text = str(
                    row.get("label", "")
                ).strip().lower()

                if label_text not in LABELS:
                    raise ValueError(
                        f"Unsupported label: {label_text}"
                    )

                label = LABELS[label_text]

                source = (
                    row.get("source") or "unspecified"
                ).strip()

                valid_rows.append({
                    "url": url,
                    "label": label,
                    "source": source,
                    "line_number": line_number,
                })

            except (ValueError, TypeError, KeyError) as exc:
                invalid_rows += 1
                print(
                    f"Skipping CSV line {line_number}: {exc}"
                )

    if not valid_rows:
        raise ValueError("No valid dataset rows were found.")

    # Second pass: detect identical normalized URLs with conflicting labels.
    labels_by_url = defaultdict(set)

    for row in valid_rows:
        labels_by_url[row["url"]].add(row["label"])

    conflicting_urls = {
        url
        for url, labels in labels_by_url.items()
        if len(labels) > 1
    }

    if conflicting_urls:
        print(
            "Conflicting normalized URLs found:",
            len(conflicting_urls),
        )

    rows_after_conflict_check = [
        row
        for row in valid_rows
        if row["url"] not in conflicting_urls
    ]

    conflicting_rows_removed = (
        len(valid_rows) - len(rows_after_conflict_check)
    )

    # Third pass: remove duplicates with the same label.
    unique_rows = []
    seen_urls = set()

    for row in rows_after_conflict_check:
        if row["url"] in seen_urls:
            continue

        seen_urls.add(row["url"])
        unique_rows.append(row)

    duplicates_removed = (
        len(rows_after_conflict_check) - len(unique_rows)
    )

    # Fourth pass: extract registered-domain groups and features.
    dataset = []

    for row in unique_rows:
        url = row["url"]

        hostname = get_hostname(url)

        domain_group = get_registered_domain(hostname)

        features = extract_features(url)

        dataset.append({
            "url": url,
            "label": row["label"],
            "source": row["source"],
            "domain_group": domain_group,
            "features": features,
        })

    if not dataset:
        raise ValueError("No usable dataset records remain.")

    labels = {
        row["label"]
        for row in dataset
    }

    if labels != {0, 1}:
        raise ValueError(
            "Dataset must contain both phishing and legitimate examples."
        )

    # Summary
    class_counts = {
        0: sum(row["label"] == 0 for row in dataset),
        1: sum(row["label"] == 1 for row in dataset),
    }

    unique_domains = len({
        row["domain_group"]
        for row in dataset
    })

    print("\n========== DATASET LOADING SUMMARY ==========")
    print("Input rows:", len(valid_rows) + invalid_rows)
    print("Invalid rows skipped:", invalid_rows)
    print("Conflicting URLs:", len(conflicting_urls))
    print("Rows removed due to conflicts:", conflicting_rows_removed)
    print("Duplicate URLs removed:", duplicates_removed)
    print("Final records:", len(dataset))
    print("Unique registered domains:", unique_domains)
    print("Legitimate records:", class_counts[0])
    print("Phishing records:", class_counts[1])

    return dataset
