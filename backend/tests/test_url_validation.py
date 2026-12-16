import pytest

from app.config import MAX_URL_LENGTH
from app.core.url_validator import URLValidationError, validate_and_normalize_url


@pytest.mark.parametrize(
    "url",
    [
        "https://example.com/%",
        "https://example.com/%2",
        "https://example.com/%GG",
        "https://exa\nmple.com",
        "https://example.com\\@evil.example",
        "https://localhost/path",
        "https://bad_host.example/path",
        "https://user:password@example.com/path",
        "ftp://example.com/file",
        "javascript:alert(1)",
        "file:///etc/passwd",
        "",
        "   ",
        "https://example.com/" + ("a" * MAX_URL_LENGTH),
    ],
)
def test_rejects_invalid_urls(url):
    with pytest.raises(URLValidationError):
        validate_and_normalize_url(url)


@pytest.mark.parametrize(
    ("url", "hostname", "scheme"),
    [
        ("http://example.com", "example.com", "http"),
        ("https://example.com/path?q=1", "example.com", "https"),
        ("http://192.0.2.10/login", "192.0.2.10", "http"),
        ("https://[2001:db8::1]/", "2001:db8::1", "https"),
    ],
)
def test_accepts_supported_urls(url, hostname, scheme):
    result = validate_and_normalize_url(url)

    assert result["hostname"] == hostname
    assert result["scheme"] == scheme
