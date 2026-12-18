import csv
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.parse import urlsplit
from urllib.request import Request, urlopen


BACKEND_DIR = Path(__file__).resolve().parents[3]

INPUT_PATH = (
    BACKEND_DIR
    / "data"
    / "raw"
    / "legitimate_candidates"
    / "legitimate_url_candidates.csv"
)

OUTPUT_PATH = (
    BACKEND_DIR
    / "data"
    / "raw"
    / "legitimate_candidates"
    / "legitimate_url_http_check.csv"
)

TIMEOUT_SECONDS = 12


def check_url(url):
    """Check reachability and record the final redirect destination."""

    result = {
        "http_status": "",
        "final_url": "",
        "initial_host": "",
        "final_host": "",
        "redirected": False,
        "host_changed": False,
        "http_check": "error",
        "error": "",
    }

    try:
        parsed = urlsplit(url)

        if parsed.scheme != "https" or not parsed.hostname:
            raise ValueError("Only valid HTTPS URLs are accepted.")

        if parsed.username or parsed.password:
            raise ValueError("URLs containing credentials are rejected.")

        result["initial_host"] = parsed.hostname.lower()

        request = Request(
            url,
            headers={
                "User-Agent": "PhishGuard-Research/1.0",
                "Range": "bytes=0-2047",
            },
        )

        with urlopen(request, timeout=TIMEOUT_SECONDS) as response:
            final_url = response.geturl()
            final_host = urlsplit(final_url).hostname or ""

            result["http_status"] = response.status
            result["final_url"] = final_url
            result["final_host"] = final_host.lower()
            result["redirected"] = final_url != url
            result["host_changed"] = (
                result["initial_host"] != result["final_host"]
            )
            result["http_check"] = (
                "reachable"
                if 200 <= response.status < 400
                else "http_error"
            )

    except HTTPError as error:
        result["http_status"] = error.code
        result["error"] = str(error)
        result["http_check"] = "http_error"

    except (URLError, TimeoutError, ValueError, OSError) as error:
        result["error"] = str(error)
        result["http_check"] = "error"

    return result


def main():
    if not INPUT_PATH.exists():
        raise FileNotFoundError(INPUT_PATH)

    with INPUT_PATH.open(
        "r", encoding="utf-8-sig", newline=""
    ) as file:
        reader = csv.DictReader(file)
        rows = list(reader)

    results = []

    print("\n========== LEGITIMATE URL HTTP CHECK ==========")
    print("Candidates:", len(rows))

    for index, row in enumerate(rows, start=1):
        url = row["url"].strip()

        print(f"\n[{index}/{len(rows)}] Checking: {url}")

        result = check_url(url)

        output_row = {
            "url": url,
            "source": row.get("source", ""),
            **result,
            "verification_status": "pending",
            "proposed_label": "",
            "verification_note": (
                "HTTP check only. Official ownership still requires "
                "independent verification."
            ),
        }

        results.append(output_row)

        print("  HTTP status:", result["http_status"])
        print("  Final host:", result["final_host"])
        print("  Redirected:", result["redirected"])
        print("  Host changed:", result["host_changed"])
        print("  Result:", result["http_check"])

    OUTPUT_PATH.parent.mkdir(parents=True, exist_ok=True)

    with OUTPUT_PATH.open(
        "w", encoding="utf-8-sig", newline=""
    ) as file:
        writer = csv.DictWriter(
            file,
            fieldnames=list(results[0].keys()),
        )
        writer.writeheader()
        writer.writerows(results)

    reachable = sum(
        row["http_check"] == "reachable"
        for row in results
    )

    changed_hosts = sum(
        row["host_changed"]
        for row in results
    )

    print("\n========== SUMMARY ==========")
    print("Total candidates:", len(results))
    print("Reachable:", reachable)
    print("Host changes:", changed_hosts)
    print("Still pending verification:", len(results))
    print("\nSaved report:", OUTPUT_PATH)


if __name__ == "__main__":
    main()
