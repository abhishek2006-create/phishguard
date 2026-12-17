
import csv
from pathlib import Path
from urllib.parse import urlsplit, urlunsplit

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
    raw_url = raw_url.strip()

    parsed = urlsplit(raw_url)
    if parsed.scheme.lower() not in {"http", "https"}:
        raise ValueError("Only HTTP and HTTPS URLs are accepted.")

    if not parsed.hostname:
        raise ValueError("URL has no hostname.")

    return urlunsplit((
        parsed.scheme.lower(),
        parsed.netloc.lower(),
        parsed.path or "/",
        parsed.query,
        "",
    ))


def load_dataset(csv_path: str | Path):
    path = Path(csv_path)

    if not path.exists():
        raise FileNotFoundError(f"Dataset not found: {path}")

    rows = []
    seen = set()

    with path.open("r", encoding="utf-8-sig", newline="") as file:
        reader = csv.DictReader(file)

        required = {"url", "label"}
        if not reader.fieldnames or not required.issubset(reader.fieldnames):
            raise ValueError("CSV must contain url and label columns.")

        for line_number, row in enumerate(reader, start=2):
            try:
                url = normalize_url(row["url"])
                label_text = row["label"].strip().lower()

                if label_text not in LABELS:
                    raise ValueError(f"Unsupported label: {label_text}")

                if url in seen:
                    continue

                seen.add(url)

                hostname = urlsplit(url).hostname or ""
                labels = hostname.split(".")
                domain_group = ".".join(labels[-2:]) if len(labels) >= 2 else hostname

                rows.append({
                    "url": url,
                    "label": LABELS[label_text],
                    "source": (row.get("source") or "unspecified").strip(),
                    "domain_group": domain_group,
                    "features": extract_features(url),
                })

            except (ValueError, TypeError, KeyError) as exc:
                print(f"Skipping CSV line {line_number}: {exc}")

    if not rows:
        raise ValueError("No valid dataset rows were found.")

    labels = {row["label"] for row in rows}
    if labels != {0, 1}:
        raise ValueError("Dataset must contain both phishing and legitimate examples.")

    return rows
