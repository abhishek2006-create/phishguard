
import math
import re
from collections import Counter
from difflib import SequenceMatcher
from urllib.parse import urlsplit

from app.ml.domain import get_domain_info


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
    "netflix", "paypal", "instagram", "whatsapp",
}


def entropy(value: str) -> float:
    """Calculate Shannon entropy of a string."""
    if not value:
        return 0.0

    counts = Counter(value)
    length = len(value)

    return -sum(
        (count / length) * math.log2(count / length)
        for count in counts.values()
    )


def extract_features(url: str) -> dict:
    """
    Extract URL-only features.

    These features must be identical during model training
    and live URL prediction.
    """
    if not isinstance(url, str):
        raise ValueError("URL must be a string.")

    url = url.strip()

    if not url:
        raise ValueError("URL cannot be empty.")

    parsed = urlsplit(url)

    hostname = parsed.hostname or ""
    hostname = hostname.lower().rstrip(".")

    if not hostname:
        raise ValueError("URL does not contain a hostname.")

    domain_info = get_domain_info(hostname)

    domain_name = domain_info["domain"]
    suffix = domain_info["suffix"]
    registered_domain = domain_info["registered_domain"]

    lower_url = url.lower()

    # Count suspicious keywords found as separate tokens.
    keyword_count = sum(
        1
        for word in SUSPICIOUS_KEYWORDS
        if re.search(
            rf"(?<![a-z0-9]){re.escape(word)}(?![a-z0-9])",
            lower_url,
        )
    )

    # Compare the registered domain's main name with known brands.
    # This is only a weak lookalike signal, not proof of impersonation.
    compact_domain = re.sub(
        r"[^a-z0-9]",
        "",
        domain_name.lower(),
    )

    brand_similarity = 0.0

    if len(compact_domain) >= 4:
        for brand in BRAND_NAMES:
            similarity = SequenceMatcher(
                None,
                compact_domain,
                brand,
            ).ratio()

            brand_similarity = max(
                brand_similarity,
                similarity,
            )

    # Detect non-standard ports.
    try:
        port = parsed.port
        has_nonstandard_port = (
            port is not None and port not in (80, 443)
        )
    except ValueError:
        has_nonstandard_port = True

    return {
        # Length features
        "url_length": len(url),
        "hostname_length": len(hostname),
        "path_length": len(parsed.path),
        "query_length": len(parsed.query),
        "registered_domain_length": len(registered_domain),
        "domain_name_length": len(domain_name),

        # Domain structure features
        "subdomain_count": domain_info["subdomain_count"],
        "is_private_suffix": int(domain_info["is_private_suffix"]),
        "has_known_suffix": int(domain_info["has_known_suffix"]),

        # Entropy features
        "hostname_entropy": entropy(hostname),
        "url_entropy": entropy(url),

        # Protocol and address features
        "uses_https": int(parsed.scheme.lower() == "https"),
        "uses_ip_address": int(domain_info["is_ip_address"]),
        "has_at_symbol": int("@" in parsed.netloc),
        "has_punycode": int("xn--" in hostname),
        "has_encoded_characters": int("%" in url),
        "has_nonstandard_port": int(has_nonstandard_port),

        # URL structure features
        "has_double_slash_in_path": int("//" in parsed.path),
        "has_query": int(bool(parsed.query)),
        "has_fragment": int(bool(parsed.fragment)),

        # Threat-related heuristic features
        "has_suspicious_tld": int(suffix in WATCHLIST_TLDS),
        "suspicious_keyword_count": keyword_count,
        "digit_count": sum(char.isdigit() for char in url),
        "special_character_count": sum(
            not char.isalnum() for char in url
        ),
        "brand_similarity": round(brand_similarity, 4),

        # Categorical feature
        "tld": suffix or "unknown",
    }
