
import ipaddress
import math
import re
from collections import Counter
from urllib.parse import urlsplit

SUSPICIOUS_KEYWORDS = {
    "account", "auth", "bank", "banking", "billing", "confirm",
    "login", "password", "payment", "recover", "secure", "signin",
    "update", "verify", "wallet",
}

WATCHLIST_TLDS = {
    "click", "country", "gq", "mov", "top", "xyz", "zip",
}

BRAND_NAMES = {
    "amazon", "apple", "facebook", "google", "microsoft",
    "netflix", "paypal", " instagram", "whatsapp",
}


def entropy(value: str) -> float:
    if not value:
        return 0.0

    counts = Counter(value)
    length = len(value)

    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def get_hostname(url: str) -> str:
    return (urlsplit(url).hostname or "").lower().rstrip(".")


def is_ip_address(hostname: str) -> bool:
    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def extract_features(url: str) -> dict:
    parsed = urlsplit(url.strip())
    hostname = get_hostname(url)
    labels = hostname.split(".") if hostname else []
    tld = labels[-1] if labels else ""

    try:
        is_ip = is_ip_address(hostname)
    except ValueError:
        is_ip = False

    lower_url = url.lower()
    keyword_count = sum(
        1 for word in SUSPICIOUS_KEYWORDS
        if re.search(
            rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])",
            lower_url,
        )
    )

    # This is a weak lookalike signal, not proof of impersonation.
    domain_part = labels[-2] if len(labels) >= 2 else hostname
    compact_domain = re.sub(r"[^a-z0-9]", "", domain_part)

    brand_similarity = 0.0
    for brand in BRAND_NAMES:
        brand = brand.strip()
        if len(compact_domain) >= 4 and brand:
            from difflib import SequenceMatcher

            similarity = SequenceMatcher(
                None, compact_domain, brand
            ).ratio()
            brand_similarity = max(brand_similarity, similarity)

    try:
        port = parsed.port
        has_nonstandard_port = port is not None and port not in (80, 443)
    except ValueError:
        has_nonstandard_port = True

    return {
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(parsed.path),
        "query_length": len(parsed.query),
        "subdomain_count": max(len(labels) - 2, 0),
        "hostname_entropy": entropy(hostname),
        "url_entropy": entropy(url),
        "uses_https": int(parsed.scheme.lower() == "https"),
        "uses_ip_address": int(is_ip),
        "has_at_symbol": int("@" in url),
        "has_punycode": int("xn--" in hostname),
        "has_encoded_characters": int("%" in url),
        "has_double_slash_in_path": int("//" in parsed.path),
        "has_query": int(bool(parsed.query)),
        "has_fragment": int(bool(parsed.fragment)),
        "has_nonstandard_port": int(has_nonstandard_port),
        "has_suspicious_tld": int(tld in WATCHLIST_TLDS),
        "suspicious_keyword_count": keyword_count,
        "digit_count": sum(char.isdigit() for char in url),
        "special_character_count": sum(
            not char.isalnum() for char in url
        ),
        "brand_similarity": round(brand_similarity, 4),
        "tld": tld or "unknown",
    }
