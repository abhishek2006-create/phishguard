def calculate_risk(features: dict) -> dict:
    score = 0
    reasons = []

    def add_signal(points: int, message: str):
        nonlocal score
        score += points
        reasons.append({
            "signal": message,
            "points": points,
        })

    if features["uses_ip_address"]:
        add_signal(25, "Website uses an IP address instead of a domain.")

    if not features["uses_https"]:
        add_signal(10, "Website does not use HTTPS.")

    if features["url_length"] > 120:
        add_signal(10, "URL is unusually long.")

    if features["hostname_length"] > 50:
        add_signal(10, "Hostname is unusually long.")

    if features["subdomain_count"] >= 3:
        add_signal(10, "Website uses multiple subdomains.")

    if features["has_at_symbol"]:
        add_signal(15, "URL contains an @ symbol.")

    if features["has_encoded_characters"]:
        add_signal(5, "URL contains percent-encoded characters.")

    if features["has_double_slash_in_path"]:
        add_signal(10, "URL contains an unusual double slash in its path.")

    if features["has_suspicious_tld"]:
        add_signal(10, "Domain uses a TLD included in the heuristic watchlist.")

    if features["suspicious_keywords"]:
        add_signal(
            min(len(features["suspicious_keywords"]) * 5, 15),
            "URL contains suspicious keywords: "
            + ", ".join(features["suspicious_keywords"]),
        )

    if features["hostname_entropy"] > 3.8 and features["hostname_length"] > 20:
        add_signal(10, "Hostname has unusually high character entropy.")

    score = min(score, 100)

    if score >= 60:
        risk_level = "high"
    elif score >= 30:
        risk_level = "medium"
    else:
        risk_level = "low"

    return {
        "risk_score": score,
        "risk_level": risk_level,
        "is_suspicious": score >= 30,
        "reasons": reasons,
    }