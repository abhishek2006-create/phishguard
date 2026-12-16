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
            "reason": "Suspicious login page",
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
