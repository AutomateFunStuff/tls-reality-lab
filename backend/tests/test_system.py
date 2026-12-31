import pytest

from fastapi.testclient import TestClient

from app.main import app

from app.core.config import (
    Settings,
    get_settings,
)


client = TestClient(app)


# ==========================================
# 1. Health Endpoint - 5 tests
# ==========================================

def test_health_status_code():

    response = client.get("/api/v1/health")

    assert response.status_code == 200


def test_health_status():

    response = client.get("/api/v1/health")

    assert response.json()["status"] == "ok"


def test_health_service():

    response = client.get("/api/v1/health")

    assert response.json()["service"] == (
        "TLS Reality Lab API"
    )


def test_health_version():

    response = client.get("/api/v1/health")

    assert response.json()["version"] == "0.1.0"


def test_health_json_content_type():

    response = client.get("/api/v1/health")

    assert response.headers[
        "content-type"
    ].startswith("application/json")


# ==========================================
# 2. Privacy Configuration - 7 tests
# ==========================================

@pytest.mark.parametrize(

    "field",

    [

        "live_scanning_enabled",

        "persistent_scan_storage",

        "session_secret_collection",

        "private_key_collection",

        "packet_capture_enabled",

        "third_party_analytics",

    ],

)
def test_privacy_disabled_features(field):

    response = client.get("/api/v1/privacy")

    assert response.status_code == 200

    assert response.json()[field] is False


def test_privacy_scope():

    response = client.get("/api/v1/privacy")

    assert response.json()["scope"] == (
        "Public HTTPS endpoint metadata only"
    )


# ==========================================
# 3. Security Headers - 4 tests
# ==========================================

@pytest.mark.parametrize(

    "header,expected",

    [

        ("cache-control", "no-store"),

        ("x-content-type-options", "nosniff"),

        ("referrer-policy", "no-referrer"),

        ("x-frame-options", "DENY"),

    ],

)
def test_security_headers(header, expected):

    response = client.get("/api/v1/health")

    assert response.headers[header] == expected


# ==========================================
# 4. CORS Restrictions - 2 tests
# ==========================================

def test_allowed_frontend_origin():

    response = client.get(

        "/api/v1/health",

        headers={
            "Origin": "http://localhost:5173"
        },

    )

    assert response.headers[
        "access-control-allow-origin"
    ] == "http://localhost:5173"


def test_unapproved_frontend_origin():

    response = client.get(

        "/api/v1/health",

        headers={
            "Origin": "https://unapproved.example"
        },

    )

    assert (
        "access-control-allow-origin"
        not in response.headers
    )


# ==========================================
# 5. Configuration - 2 tests
# ==========================================

def test_default_scanner_configuration():

    settings = Settings()

    assert settings.allowed_tls_port == 443

    assert settings.probe_timeout_seconds == 10

    assert settings.scan_timeout_seconds == 60


def test_openssl_binary_override(monkeypatch):

    monkeypatch.setenv(

        "TLS_LAB_OPENSSL_BINARY",

        "/custom/bin/openssl",

    )

    settings = get_settings()

    assert settings.openssl_binary == (
        "/custom/bin/openssl"
    )
