import ipaddress
import re
from urllib.parse import urlsplit, urlunsplit

from app.config import MAX_URL_LENGTH

ALLOWED_SCHEMES = frozenset({"http", "https"})


class URLValidationError(ValueError):
    pass


def validate_and_normalize_url(raw_url: str) -> dict:
    if not isinstance(raw_url, str):
        raise URLValidationError("URL must be a string.")

    raw_url = raw_url.strip()

    if not raw_url:
        raise URLValidationError("URL cannot be empty.")

    if len(raw_url) > MAX_URL_LENGTH:
        raise URLValidationError("URL exceeds the maximum allowed length.")

    if any(ord(char) < 32 or ord(char) == 127 for char in raw_url):
        raise URLValidationError("URL contains control characters.")

    if "\\" in raw_url:
        raise URLValidationError("Backslashes are not permitted in URLs.")

    if re.search(r"%(?![0-9a-fA-F]{2})", raw_url):
        raise URLValidationError("URL contains invalid percent encoding.")

    try:
        parsed = urlsplit(raw_url)

        scheme = parsed.scheme.lower()

        if scheme not in ALLOWED_SCHEMES:
            raise URLValidationError("Only HTTP and HTTPS URLs are supported.")

        if not parsed.netloc:
            raise URLValidationError("URL must contain a hostname.")

        if parsed.username is not None or parsed.password is not None:
            raise URLValidationError(
                "URLs containing embedded credentials are not permitted."
            )

        hostname = parsed.hostname

        if not hostname:
            raise URLValidationError("Hostname is missing.")

        try:
            port = parsed.port
        except ValueError as exc:
            raise URLValidationError("Invalid port number.") from exc

        hostname = hostname.rstrip(".").lower()

        if not hostname:
            raise URLValidationError("Invalid hostname.")

        try:
            ipaddress.ip_address(hostname)
            is_ip_address = True
            normalized_host = hostname
        except ValueError:
            is_ip_address = False

            try:
                normalized_host = hostname.encode("idna").decode("ascii")
            except UnicodeError as exc:
                raise URLValidationError("Invalid internationalized hostname.") from exc

            if len(normalized_host) > 253:
                raise URLValidationError("Hostname is too long.")

            labels = normalized_host.split(".")

            if len(labels) < 2:
                raise URLValidationError("A fully qualified domain name is required.")

            for label in labels:
                if (
                    not label
                    or len(label) > 63
                    or not re.fullmatch(
                        r"[a-z0-9](?:[a-z0-9-]*[a-z0-9])?",
                        label,
                    )
                ):
                    raise URLValidationError("Hostname contains invalid labels.")

        # IPv6 addresses need brackets in a URL authority.
        authority_host = (
            f"[{normalized_host}]"
            if ":" in normalized_host
            else normalized_host
        )

        netloc = authority_host

        if port is not None:
            netloc = f"{netloc}:{port}"

        normalized_url = urlunsplit(
            (
                scheme,
                netloc,
                parsed.path or "/",
                parsed.query,
                "",  # Fragments are not sent to the server.
            )
        )

        return {
            "original_url": raw_url,
            "normalized_url": normalized_url,
            "hostname": normalized_host,
            "scheme": scheme,
            "is_ip_address": is_ip_address,
            "has_query": bool(parsed.query),
            "path": parsed.path or "/",
        }

    except URLValidationError:
        raise
    except Exception as exc:
        raise URLValidationError("Unable to parse the supplied URL.") from exc