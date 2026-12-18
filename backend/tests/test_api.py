import pytest
from fastapi.testclient import TestClient
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from app.main import app
from app.database.connection import Base, get_db
from app.database import models  # noqa: F401 - register tables for test DB.

client = TestClient(app)


@pytest.fixture(scope="module", autouse=True)
def isolate_api_tests_from_application_database(tmp_path_factory):
    test_db_path = tmp_path_factory.mktemp("api-db") / "api-tests.sqlite3"
    test_engine = create_engine(
        f"sqlite:///{test_db_path.as_posix()}",
        connect_args={"check_same_thread": False},
    )
    Base.metadata.create_all(bind=test_engine)
    test_session_factory = sessionmaker(bind=test_engine, autoflush=False)

    def override_get_db():
        db = test_session_factory()
        try:
            yield db
        finally:
            db.close()

    app.dependency_overrides[get_db] = override_get_db
    yield
    app.dependency_overrides.pop(get_db, None)
    test_engine.dispose()

def test_health_endpoint():
    response = client.get("/api/health")

    assert response.status_code == 200
    assert response.json()["status"] == "healthy"

def test_root_endpoint():
    response = client.get("/")

    assert response.status_code == 200
    assert response.json()["message"] == "Welcome to PhishGuard API"

def test_check_valid_https_url():
    response = client.post(
        "/api/check-url",
        json={"url": "https://example.com"},
    )

    assert response.status_code == 200

    data = response.json()

    assert "risk_score" in data
    assert "risk_level" in data
    assert "reasons" in data
    assert "features" in data
    assert data["domain"] == "example.com"
    assert data["risk_level"] in ["low", "medium", "high"]

def test_check_ip_address_url():
    response = client.post(
        "/api/check-url",
        json={"url": "http://192.0.2.10/login"},
    )

    assert response.status_code == 200

    data = response.json()

    assert data["features"]["uses_ip_address"] is True
    assert data["risk_score"] >= 25

def test_reject_javascript_url():
    response = client.post(
        "/api/check-url",
        json={"url": "javascript:alert(1)"},
    )

    assert response.status_code == 422

def test_reject_embedded_credentials():
    response = client.post(
        "/api/check-url",
        json={"url": "https://user:password@example.com"},
    )

    assert response.status_code == 422

def test_history_endpoint():
    response = client.get("/api/history")

    assert response.status_code == 200
    assert "items" in response.json()

def test_stats_endpoint():
    response = client.get("/api/stats")

    assert response.status_code == 200

    data = response.json()

    assert "total_checks" in data
    assert "suspicious_checks" in data
    assert "high_risk_checks" in data

def test_report_endpoint():
    response = client.post(
        "/api/report",
        json={
            "url": "https://example.org/login",
            "reason": "other",
            "description": "Testing report submission.",
        },
    )

    assert response.status_code == 200
    assert response.json()["status"] == "pending"

def test_get_reports_endpoint():
    response = client.get("/api/reports")

    assert response.status_code == 200
    assert "items" in response.json()

def test_invalid_scheme_is_rejected():
    response = client.post(
        "/api/check-url",
        json={"url": "ftp://example.com/file"},
    )

    assert response.status_code == 422


def test_database_failure_returns_safe_error_and_logs(caplog, monkeypatch):
    class FailingSession:
        def add(self, record):
            pass

        def query(self, model):
            class EmptyQuery:
                def all(self):
                    return []

            return EmptyQuery()

        def commit(self):
            raise SQLAlchemyError("sensitive database details")
    def override_get_db():
        yield FailingSession()

    monkeypatch.setitem(app.dependency_overrides, get_db, override_get_db)
    response = client.post(
        "/api/check-url",
        json={"url": "https://example.com"},
    )

    assert response.status_code == 503
    assert response.json() == {"detail": "Database operation failed."}
    assert "sensitive database details" not in response.text
    assert "Database operation failed" in caplog.text


@pytest.mark.parametrize(
    ("origin", "allowed"),
    [
        ("http://localhost:5173", True),
        ("http://127.0.0.1:5173", True),
        ("chrome-extension://aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa", True),
        ("chrome-extension://arbitrary-value", False),
        ("https://attacker.example", False),
    ],
)
def test_cors_origin_allowlist(origin, allowed):
    response = client.options(
        "/api/health",
        headers={
            "Origin": origin,
            "Access-Control-Request-Method": "GET",
        },
    )

    if allowed:
        assert response.headers.get("access-control-allow-origin") == origin
        assert response.status_code == 200
    else:
        assert "access-control-allow-origin" not in response.headers


def test_create_and_list_allow_domain_rule():
    response = client.post(
        "/api/domain-rules",
        json={
            "domain": "Example.COM",
            "rule_type": "allow",
            "description": "Approved test domain",
        },
    )

    assert response.status_code == 201

    created = response.json()
    assert created["domain"] == "example.com"
    assert created["rule_type"] == "allow"
    assert created["description"] == "Approved test domain"
    assert "id" in created
    assert "created_at" in created

    list_response = client.get("/api/domain-rules")

    assert list_response.status_code == 200
    assert any(
        item["id"] == created["id"]
        for item in list_response.json()["items"]
    )


def test_create_block_domain_rule():
    response = client.post(
        "/api/domain-rules",
        json={
            "domain": "malicious.example",
            "rule_type": "block",
            "description": "Blocked test domain",
        },
    )

    assert response.status_code == 201
    assert response.json()["domain"] == "malicious.example"
    assert response.json()["rule_type"] == "block"


def test_duplicate_domain_rule_returns_conflict():
    payload = {
        "domain": "duplicate.example",
        "rule_type": "allow",
    }

    first_response = client.post("/api/domain-rules", json=payload)
    second_response = client.post(
        "/api/domain-rules",
        json={
            "domain": "DUPLICATE.EXAMPLE",
            "rule_type": "block",
        },
    )

    assert first_response.status_code == 201
    assert second_response.status_code == 409


@pytest.mark.parametrize(
    "domain",
    [
        "https://example.com",
        "example.com/login",
        "example.com:8080",
        "user@example.com",
        "192.0.2.10",
        "bad_host.example",
    ],
)
def test_invalid_domain_rules_are_rejected(domain):
    response = client.post(
        "/api/domain-rules",
        json={
            "domain": domain,
            "rule_type": "allow",
        },
    )

    assert response.status_code == 422


def test_delete_domain_rule():
    create_response = client.post(
        "/api/domain-rules",
        json={
            "domain": "delete-test.example",
            "rule_type": "block",
        },
    )

    assert create_response.status_code == 201
    rule_id = create_response.json()["id"]

    delete_response = client.delete(
        f"/api/domain-rules/{rule_id}"
    )

    assert delete_response.status_code == 200
    assert delete_response.json()["id"] == rule_id

    list_response = client.get("/api/domain-rules")

    assert all(
        item["id"] != rule_id
        for item in list_response.json()["items"]
    )


def test_delete_nonexistent_domain_rule_returns_404():
    response = client.delete("/api/domain-rules/999999")

    assert response.status_code == 404



def test_allow_rule_overrides_scan_assessment_and_is_saved():
    rule_response = client.post(
        "/api/domain-rules",
        json={
            "domain": "policy-allow-test.com",
            "rule_type": "allow",
            "description": "Policy integration test",
        },
    )
    assert rule_response.status_code == 201

    scan_response = client.post(
        "/api/check-url",
        json={"url": "https://www.policy-allow-test.com/login"},
    )

    assert scan_response.status_code == 200

    result = scan_response.json()

    assert result["policy_action"] == "allow"
    assert result["domain_override"]["domain"] == "policy-allow-test.com"

    history_response = client.get("/api/history")

    assert history_response.status_code == 200

    saved_scan = next(
        item for item in history_response.json()["items"]
        if item["id"] == result["id"]
    )

    assert saved_scan["policy_action"] == "allow"
    assert saved_scan["domain_override"]["domain"] == "policy-allow-test.com"


def test_block_rule_applies_to_domain():
    rule_response = client.post(
        "/api/domain-rules",
        json={
            "domain": "policy-block-test.com",
            "rule_type": "block",
            "description": "Policy integration test",
        },
    )
    assert rule_response.status_code == 201

    scan_response = client.post(
        "/api/check-url",
        json={"url": "https://policy-block-test.com/login"},
    )

    assert scan_response.status_code == 200

    result = scan_response.json()

    assert result["policy_action"] == "block"
    assert result["domain_override"]["rule_type"] == "block"


def test_more_specific_domain_rule_takes_precedence():
    parent_response = client.post(
        "/api/domain-rules",
        json={
            "domain": "policy-specific-test.com",
            "rule_type": "allow",
        },
    )
    assert parent_response.status_code == 201

    child_response = client.post(
        "/api/domain-rules",
        json={
            "domain": "evil.policy-specific-test.com",
            "rule_type": "block",
        },
    )
    assert child_response.status_code == 201

    scan_response = client.post(
        "/api/check-url",
        json={
            "url": "https://evil.policy-specific-test.com/login",
        },
    )

    assert scan_response.status_code == 200

    result = scan_response.json()

    assert result["policy_action"] == "block"
    assert (
        result["domain_override"]["domain"]
        == "evil.policy-specific-test.com"
    )


def test_domain_rule_does_not_match_similar_hostname():
    rule_response = client.post(
        "/api/domain-rules",
        json={
            "domain": "policy-boundary-test.com",
            "rule_type": "allow",
        },
    )
    assert rule_response.status_code == 201

    scan_response = client.post(
        "/api/check-url",
        json={
            "url": "https://notpolicy-boundary-test.com/login",
        },
    )

    assert scan_response.status_code == 200

    result = scan_response.json()

    assert result["policy_action"] == "assess"
    assert result["domain_override"] is None


def test_scan_without_domain_rule_uses_assess_policy():
    scan_response = client.post(
        "/api/check-url",
        json={
            "url": "https://no-policy-rule-test.com/",
        },
    )

    assert scan_response.status_code == 200

    result = scan_response.json()

    assert result["policy_action"] == "assess"
    assert result["domain_override"] is None
