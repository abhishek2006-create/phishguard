import ipaddress
import math
import re
from urllib.parse import urlsplit

SUSPICIOUS_KEYWORDS = {
    "login",
    "signin",
    "verify",
    "verification",
    "account",
    "password",
    "secure",
    "update",
    "wallet",
    "banking",
    "confirm",
    "recover",
    "authentication"
}

SUSPICIOUS_TLDS = {
    "zip",
    "mov",
    "top",
    "xyz",
    "click",
    "country",
    "gq",
}

def calculate_entropy(value: str) -> float:
    if not value:
        return 0.0

    frequencies = {}

    for char in value:
        frequencies[char] = frequencies.get(char,0) + 1

    entropy = 0.0
    length = len(value)

    for count in frequencies.values():
        probability = count/length
        entropy -= probability*math.log2(probability)

    return round(entropy,3)

def extract_url_features(url_data: dict) -> dict:
    url = url_data["normalized_url"]
    hostname = url_data["hostname"]

    parsed = urlsplit(url)

    try:
        ipaddress.ip_address(hostname)
        uses_ip_address = True
    except ValueError:
        uses_ip_address = False

    labels = hostname.split(".")

    domain_extension = labels[-1] if labels else ""

    lower_url = url.lower()

    found_keywords = [
        keyword
        for keyword in sorted(SUSPICIOUS_KEYWORDS)
        if re.search(
            rf"(?<![a-z0-9]){re.escape(keyword)}(?![a-z0-9])",
            lower_url,
        )
    ]

    return {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "subdomain_count": max(len(labels) - 2, 0),
        "uses_https": parsed.scheme == "https",
        "uses_ip_address": uses_ip_address,
        "has_at_symbol": "@" in url,
        "has_encoded_characters": "%" in url,
        "has_double_slash_in_path": "//" in parsed.path,
        "has_suspicious_tld": domain_extension in SUSPICIOUS_TLDS,
        "suspicious_keywords": found_keywords,
        "hostname_entropy": calculate_entropy(hostname),
        "has_query": bool(parsed.query),
    }