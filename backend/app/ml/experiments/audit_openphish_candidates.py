import csv
import json
from collections import Counter, defaultdict
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

from app.ml.domain import get_domain_info


BACKEND_DIR = Path(__file__).resolve().parents[3]

OPENPHISH_PATH = (
    BACKEND_DIR / "data/raw/phishing_candidates/"
    "openphish_feed_2026-12-18.txt"
)
PHIUSIIL_PATH = BACKEND_DIR / "data/processed/phiusiil_url_only.csv"
LEGITIMATE_PATH = (
    BACKEND_DIR / "data/raw/legitimate_candidates/"
    "legitimate_url_candidates.csv"
)
REGRESSION_PATH = (
    BACKEND_DIR / "data/evaluation/"
    "legitimate_mult_page_urls.csv"
)

OUTPUT_DIR = BACKEND_DIR / "data/evaluation/openphish_audit"


def normalize_url(value):
    """Normalize a URL offline. Never makes a network request."""
    if not isinstance(value, str) or not value.strip():
        raise ValueError("Empty URL")

    value = value.strip()
    parsed = urlsplit(value)

    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Unsupported URL scheme")

    if not parsed.hostname:
        raise ValueError("Missing hostname")

    if parsed.username or parsed.password:
        raise ValueError("Credentials in URL are not accepted")

    hostname = parsed.hostname.lower().rstrip(".")

    if not hostname:
        raise ValueError("Invalid hostname")

    # Preserve a valid port, if one is present.
    port = parsed.port
    if ":" in hostname and not hostname.startswith("["):
        netloc = f"[{hostname}]"
    else:
        netloc = hostname

    if port is not None:
        netloc = f"{netloc}:{port}"

    normalized = urlunsplit((
        parsed.scheme.lower(),
        netloc,
        parsed.path or "/",
        parsed.query,
        "",
    ))

    return normalized, hostname, parsed


def read_url_file(path):
    with path.open("r", encoding="utf-8-sig") as file:
        return [
            line.strip()
            for line in file
            if line.strip() and line.strip().lower() != "url"
        ]


def read_csv_urls(path):
    with path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)
        return list(reader)


def write_csv(path, rows, fieldnames):
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("w", encoding="utf-8-sig", newline="") as file:
        writer = csv.DictWriter(file, fieldnames=fieldnames)
        writer.writeheader()
        writer.writerows(rows)


def main():
    for path in (
        OPENPHISH_PATH,
        PHIUSIIL_PATH,
        LEGITIMATE_PATH,
        REGRESSION_PATH,
    ):
        if not path.exists():
            raise FileNotFoundError(path)

    OUTPUT_DIR.mkdir(parents=True, exist_ok=True)

    # ---------------------------------------------------------
    # 1. Read and normalize OpenPhish candidates offline.
    # ---------------------------------------------------------
    raw_urls = read_url_file(OPENPHISH_PATH)

    candidate_rows = []
    invalid_rows = []
    seen_urls = set()
    duplicate_count = 0

    for original_url in raw_urls:
        try:
            normalized, hostname, parsed = normalize_url(original_url)
            domain_info = get_domain_info(hostname)

            if normalized in seen_urls:
                duplicate_count += 1
                continue

            seen_urls.add(normalized)

            candidate_rows.append({
                "original_url": original_url,
                "normalized_url": normalized,
                "scheme": parsed.scheme.lower(),
                "hostname": hostname,
                "registered_domain": domain_info["registered_domain"],
                "public_suffix": domain_info["suffix"],
                "is_ip_address": domain_info["is_ip_address"],
                "has_query": bool(parsed.query),
                "path_length": len(parsed.path),
                "source": "OpenPhish Community Feed",
                "source_snapshot": "2026-12-18",
                "proposed_label": 1,
                "verification_status": "feed_sourced_pending_review",
            })

        except Exception as error:
            invalid_rows.append({
                "original_url": original_url,
                "error": str(error),
            })

    # ---------------------------------------------------------
    # 2. Build exact URL and registered-domain indexes.
    # ---------------------------------------------------------
    candidate_exact = {
        row["normalized_url"] for row in candidate_rows
    }
    candidate_domains = {
        row["registered_domain"] for row in candidate_rows
    }

    # ---------------------------------------------------------
    # 3. Compare with PhiUSIIL.
    # ---------------------------------------------------------
    phi_rows = read_csv_urls(PHIUSIIL_PATH)
    phi_exact = set()
    phi_domain_labels = defaultdict(set)

    for row in phi_rows:
        try:
            normalized, hostname, _ = normalize_url(row["url"])
            domain = get_domain_info(hostname)["registered_domain"]
            label = str(row.get("label", "")).strip()

            phi_exact.add(normalized)
            phi_domain_labels[domain].add(label)
        except Exception:
            continue

    phi_exact_overlap = candidate_exact & phi_exact
    phi_domain_overlap = candidate_domains & set(phi_domain_labels)

    phi_overlap_rows = []
    for domain in sorted(phi_domain_overlap):
        labels = sorted(phi_domain_labels[domain])
        phi_overlap_rows.append({
            "registered_domain": domain,
            "phiusiil_labels": "|".join(labels),
            "has_label_0": "0" in labels,
            "has_label_1": "1" in labels,
            "label_conflict": len(labels) > 1,
        })

    # ---------------------------------------------------------
    # 4. Compare with legitimate candidates and regression set.
    # ---------------------------------------------------------
    legitimate_rows = read_csv_urls(LEGITIMATE_PATH)
    regression_rows = read_csv_urls(REGRESSION_PATH)

    def build_reference_index(rows):
        exact = set()
        domains = set()

        for row in rows:
            try:
                normalized, hostname, _ = normalize_url(row["url"])
                exact.add(normalized)
                domains.add(
                    get_domain_info(hostname)["registered_domain"]
                )
            except Exception:
                continue

        return exact, domains

    legitimate_exact, legitimate_domains = build_reference_index(
        legitimate_rows
    )
    regression_exact, regression_domains = build_reference_index(
        regression_rows
    )

    # ---------------------------------------------------------
    # 5. Save normalized candidates and overlap reports.
    # ---------------------------------------------------------
    candidate_fields = [
        "original_url",
        "normalized_url",
        "scheme",
        "hostname",
        "registered_domain",
        "public_suffix",
        "is_ip_address",
        "has_query",
        "path_length",
        "source",
        "source_snapshot",
        "proposed_label",
        "verification_status",
    ]

    write_csv(
        OUTPUT_DIR / "openphish_normalized_candidates.csv",
        candidate_rows,
        candidate_fields,
    )

    write_csv(
        OUTPUT_DIR / "invalid_urls.csv",
        invalid_rows,
        ["original_url", "error"],
    )

    write_csv(
        OUTPUT_DIR / "phiusiil_domain_overlaps.csv",
        phi_overlap_rows,
        [
            "registered_domain",
            "phiusiil_labels",
            "has_label_0",
            "has_label_1",
            "label_conflict",
        ],
    )

    def write_reference_overlaps(name, exact_set, domain_set):
        exact_matches = sorted(candidate_exact & exact_set)
        domain_matches = sorted(candidate_domains & domain_set)

        write_csv(
            OUTPUT_DIR / f"{name}_exact_url_overlaps.csv",
            [{"normalized_url": url} for url in exact_matches],
            ["normalized_url"],
        )

        write_csv(
            OUTPUT_DIR / f"{name}_domain_overlaps.csv",
            [{"registered_domain": domain} for domain in domain_matches],
            ["registered_domain"],
        )

        return {
            "exact_url_overlaps": len(exact_matches),
            "registered_domain_overlaps": len(domain_matches),
        }

    legitimate_overlap = write_reference_overlaps(
        "legitimate_candidates",
        legitimate_exact,
        legitimate_domains,
    )

    regression_overlap = write_reference_overlaps(
        "external_regression",
        regression_exact,
        regression_domains,
    )

    label_counts = Counter()
    for labels in phi_domain_labels.values():
        for label in labels:
            label_counts[label] += 1

    summary = {
        "source": "OpenPhish Community Feed",
        "snapshot_date": "2026-12-18",
        "input_url_count": len(raw_urls),
        "normalized_unique_url_count": len(candidate_rows),
        "duplicate_count": duplicate_count,
        "invalid_count": len(invalid_rows),
        "unique_registered_domains": len(candidate_domains),
        "phiusiil_exact_url_overlaps": len(phi_exact_overlap),
        "phiusiil_registered_domain_overlaps": len(phi_domain_overlap),
        "phiusiil_overlapping_domains_with_both_labels": sum(
            len(phi_domain_labels[d]) > 1
            for d in phi_domain_overlap
        ),
        "legitimate_candidate_overlaps": legitimate_overlap,
        "external_regression_overlaps": regression_overlap,
        "note": (
            "Offline audit only. No candidate URL was visited. "
            "Feed-sourced candidates are not automatically approved "
            "for model training."
        ),
    }

    with (OUTPUT_DIR / "audit_summary.json").open(
        "w", encoding="utf-8"
    ) as file:
        json.dump(summary, file, indent=2)

    print("\n========== OPENPHISH OFFLINE AUDIT ==========")
    for key, value in summary.items():
        print(f"{key}: {value}")

    print("\nPhiUSIIL label counts in loaded rows:", dict(label_counts))
    print("\nReports saved in:", OUTPUT_DIR)


if __name__ == "__main__":
    main()
