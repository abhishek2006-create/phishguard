
import ipaddress
from urllib.parse import urlsplit

import tldextract


DOMAIN_EXTRACTOR = tldextract.TLDExtract(
    suffix_list_urls=(),
    include_psl_private_domains=True,
)

def normalize_hostname(hostname: str) -> str:
    """
    Normalize a hostname.

    - Remove surrounding whitespace.
    - Convert to lowercase.
    - Remove trailing dots.
    """

    if not isinstance(hostname, str):
        raise ValueError("Hostname must be a string.")

    hostname = hostname.strip().lower().rstrip(".")

    if not hostname:
        raise ValueError("Hostname cannot be empty.")

    return hostname


def get_hostname(url: str) -> str:
    """
    Extract hostname from a URL.

    Example:
        https://login.example.com/account
        -> login.example.com
    """

    if not isinstance(url, str):
        raise ValueError("URL must be a string.")

    parsed = urlsplit(url.strip())

    hostname = parsed.hostname

    if not hostname:
        raise ValueError("URL does not contain a hostname.")

    return normalize_hostname(hostname)



def is_ip_address(hostname: str) -> bool:
    """
    Return True if hostname is an IPv4 or IPv6 address.
    """

    hostname = normalize_hostname(hostname)

    try:
        ipaddress.ip_address(hostname)
        return True
    except ValueError:
        return False


def get_domain_info(hostname: str) -> dict:
    """
    Extract domain information using the Public Suffix List.

    Example:
        login.example.co.uk

        registered_domain = example.co.uk
        domain = example
        suffix = co.uk
        subdomain = login

    Private suffixes are supported, for example:
        shop-a.blogspot.com

        registered_domain = shop-a.blogspot.com
        suffix = blogspot.com
    """

    hostname = normalize_hostname(hostname)

    # IP addresses are not registered domains.
    if is_ip_address(hostname):
        return {
            "hostname": hostname,
            "registered_domain": hostname,
            "domain": "",
            "suffix": "",
            "subdomain": "",
            "subdomain_count": 0,
            "is_ip_address": True,
            "is_private_suffix": False,
            "has_known_suffix": False,
        }

    extracted = DOMAIN_EXTRACTOR(hostname)

    registered_domain = (
        extracted.top_domain_under_public_suffix
    )

    if not registered_domain:
        return {
            "hostname": hostname,
            "registered_domain": hostname,
            "domain": extracted.domain,
            "suffix": extracted.suffix,
            "subdomain": extracted.subdomain,
            "subdomain_count": (
                len(extracted.subdomain.split("."))
                if extracted.subdomain
                else 0
            ),
            "is_ip_address": False,
            "is_private_suffix": extracted.is_private,
            "has_known_suffix": False,
        }

    subdomain = extracted.subdomain

    return {
        "hostname": hostname,
        "registered_domain": registered_domain,
        "domain": extracted.domain,
        "suffix": extracted.suffix,
        "subdomain": subdomain,
        "subdomain_count": (
            len(subdomain.split("."))
            if subdomain
            else 0
        ),
        "is_ip_address": False,
        "is_private_suffix": extracted.is_private,
        "has_known_suffix": True,
    }


def get_registered_domain(hostname: str) -> str:
    """
    Return the registered domain or safe hostname fallback.
    """

    return get_domain_info(hostname)["registered_domain"]


def get_public_suffix(hostname: str) -> str:
    """
    Return the public suffix.

    Examples:
        example.com -> com
        example.co.uk -> co.uk
    """

    return get_domain_info(hostname)["suffix"]


def get_subdomain(hostname: str) -> str:
    """
    Return the subdomain portion.

    Examples:
        login.example.com -> login
        example.com -> ""
    """

    return get_domain_info(hostname)["subdomain"]


def get_subdomain_count(hostname: str) -> int:
    """
    Return the number of subdomain labels.

    Examples:
        login.example.com -> 1
        auth.login.example.com -> 2
        example.com -> 0
    """

    return get_domain_info(hostname)["subdomain_count"]
