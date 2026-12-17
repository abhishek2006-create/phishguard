
from app.ml.features import extract_features


def test_https_url_features():
    features = extract_features("https://example.com/login")

    assert features["uses_https"] == 1
    assert features["hostname_length"] > 0
    assert features["suspicious_keyword_count"] == 1


def test_ip_address_feature():
    features = extract_features("http://192.0.2.10/login")

    assert features["uses_ip_address"] == 1


def test_punycode_feature():
    features = extract_features("https://xn--example-9d0b.com")

    assert features["has_punycode"] == 1


def test_feature_values_are_supported_types():
    features = extract_features("https://example.org/path?q=1")

    assert all(
        isinstance(value, (int, float, str))
        for value in features.values()
    )
