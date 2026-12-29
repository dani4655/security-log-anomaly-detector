"""JWT issuance, role matrix, token rejection, and rate limiting."""

from __future__ import annotations

from datetime import UTC, datetime, timedelta

import jwt
import pytest

from detector.config import get_settings
from detector.main import create_app
from detector.rbac import ROUTE_MIN_ROLE, Role
from detector.tokens import DEFAULT_JWT_SECRET, issue_access_token

DEMO_PASSWORDS = {
    "viewer": ("viewer-demo", "glassmere-viewer"),
    "analyst": ("analyst-demo", "glassmere-analyst"),
    "admin": ("admin-demo", "glassmere-admin"),
}

# Authorized calls use empty or missing resources so the expected status is
# stable on a fresh database. 401/403 must not appear for a sufficient role.
ROUTE_CASES: list[tuple[str, str, dict | None, Role, int]] = [
    ("GET", "/alerts", None, Role.VIEWER, 200),
    ("GET", "/alerts/9999", None, Role.VIEWER, 404),
    ("GET", "/badges/EMP-404/profile", None, Role.VIEWER, 404),
    ("GET", "/model/metrics", None, Role.VIEWER, 404),
    ("GET", "/model/drift", None, Role.VIEWER, 404),
    ("GET", "/model/versions", None, Role.VIEWER, 200),
    ("GET", "/patrols/routes", None, Role.VIEWER, 200),
    ("GET", "/patrols/shifts", None, Role.VIEWER, 200),
    ("GET", "/patrols/shifts/9999", None, Role.VIEWER, 404),
    ("GET", "/patrols/guards/GRD-404/summary", None, Role.VIEWER, 404),
    ("GET", "/suppressions", None, Role.VIEWER, 200),
    ("GET", "/webhooks", None, Role.VIEWER, 200),
    ("GET", "/webhooks/deliveries", None, Role.VIEWER, 200),
    ("POST", "/alerts/9999/investigation", None, Role.ANALYST, 404),
    ("PATCH", "/alerts/9999", {"status": "acknowledged"}, Role.ANALYST, 404),
    ("POST", "/events", {}, Role.ADMIN, 422),
    ("POST", "/events/upload", None, Role.ADMIN, 422),
    ("POST", "/model/train", None, Role.ADMIN, 400),
    ("POST", "/suppressions", {}, Role.ADMIN, 422),
    ("DELETE", "/suppressions/9999", None, Role.ADMIN, 404),
    ("POST", "/patrols/routes", {}, Role.ADMIN, 422),
    ("POST", "/webhooks", {}, Role.ADMIN, 422),
    ("PATCH", "/webhooks/9999", {"enabled": True}, Role.ADMIN, 404),
    ("DELETE", "/webhooks/9999", None, Role.ADMIN, 404),
    ("POST", "/webhooks/deliveries/9999/replay", None, Role.ADMIN, 404),
    ("POST", "/webhooks/dispatch-once", None, Role.ADMIN, 200),
    ("POST", "/webhooks/escalate-once", None, Role.ADMIN, 200),
]

ROLE_RANK = {Role.VIEWER: 1, Role.ANALYST: 2, Role.ADMIN: 3, "service": 3}
ACTORS = ("anonymous", "viewer", "analyst", "admin", "service")


def _token_headers(client, role: str) -> dict[str, str]:
    username, password = DEMO_PASSWORDS[role]
    response = client.post("/auth/token", json={"username": username, "password": password})
    assert response.status_code == 200, response.text
    return {"Authorization": f"Bearer {response.json()['access_token']}"}


def _headers_for(client, actor: str) -> dict[str, str]:
    if actor == "anonymous":
        return {}
    if actor == "service":
        return {"X-API-Key": "test-key"}
    return _token_headers(client, actor)


def _expected_status(actor: str, minimum: Role, allowed_status: int) -> int:
    if actor == "anonymous":
        return 401
    rank = ROLE_RANK[actor] if actor == "service" else ROLE_RANK[Role(actor)]
    if rank < ROLE_RANK[minimum]:
        return 403
    return allowed_status


def test_token_endpoint_issues_role_claims(client):
    response = client.post(
        "/auth/token", json={"username": "analyst-demo", "password": "glassmere-analyst"}
    )
    assert response.status_code == 200
    body = response.json()
    assert body["token_type"] == "bearer"
    assert body["role"] == "analyst"
    assert body["subject"] == "analyst-demo"
    assert body["expires_in"] == get_settings().jwt_ttl_seconds
    claims = jwt.decode(
        body["access_token"],
        get_settings().jwt_secret,
        algorithms=["HS256"],
        audience=get_settings().jwt_audience,
        issuer=get_settings().jwt_issuer,
    )
    assert claims["role"] == "analyst"
    assert claims["sub"] == "analyst-demo"
    assert {"exp", "iat", "aud", "iss"} <= set(claims)


def test_token_endpoint_rejects_bad_password(client):
    response = client.post(
        "/auth/token", json={"username": "viewer-demo", "password": "wrong-password"}
    )
    assert response.status_code == 401


def test_api_key_still_reaches_admin_routes(client, auth_headers):
    assert client.get("/alerts", headers=auth_headers).status_code == 200
    assert client.post("/model/train", headers=auth_headers).status_code == 400


@pytest.mark.parametrize("method,path,payload,minimum,allowed_status", ROUTE_CASES)
@pytest.mark.parametrize("actor", ACTORS)
def test_role_matrix(client, method, path, payload, minimum, allowed_status, actor):
    headers = _headers_for(client, actor)
    response = client.request(method, path, json=payload, headers=headers)
    assert response.status_code == _expected_status(actor, minimum, allowed_status)


def test_route_table_covers_every_private_operation(client):
    spec = client.get("/openapi.json").json()
    public = {("GET", "/health"), ("GET", "/metrics"), ("POST", "/auth/token")}
    found: set[tuple[str, str]] = set()
    for path, methods in spec["paths"].items():
        for method in methods:
            if method not in {"get", "post", "patch", "put", "delete"}:
                continue
            key = (method.upper(), path)
            if key in public:
                continue
            found.add(key)
    assert found == set(ROUTE_MIN_ROLE)
    covered = {(method, _template(path)) for method, path, *_rest in ROUTE_CASES}
    assert covered == set(ROUTE_MIN_ROLE)


def _template(path: str) -> str:
    replacements = {
        "/alerts/9999/investigation": "/alerts/{alert_id}/investigation",
        "/alerts/9999": "/alerts/{alert_id}",
        "/badges/EMP-404/profile": "/badges/{badge_id}/profile",
        "/suppressions/9999": "/suppressions/{suppression_id}",
        "/patrols/shifts/9999": "/patrols/shifts/{shift_id}",
        "/patrols/guards/GRD-404/summary": "/patrols/guards/{badge_id}/summary",
        "/webhooks/deliveries/9999/replay": "/webhooks/deliveries/{delivery_id}/replay",
        "/webhooks/9999": "/webhooks/{webhook_id}",
    }
    return replacements.get(path, path)


def test_expired_token_is_rejected(client):
    token = issue_access_token(
        "viewer-demo",
        "viewer",
        now=datetime.now(UTC) - timedelta(hours=2),
        ttl_seconds=60,
    )
    response = client.get("/alerts", headers={"Authorization": f"Bearer {token}"})
    assert response.status_code == 401


def test_tampered_token_is_rejected(client):
    headers = _token_headers(client, "viewer")
    token = headers["Authorization"].split(" ", 1)[1]
    head, payload, signature = token.split(".")
    tampered = f"{head}.{payload[:-2]}aa.{signature}"
    response = client.get("/alerts", headers={"Authorization": f"Bearer {tampered}"})
    assert response.status_code == 401


def test_wrong_audience_and_issuer_are_rejected(client):
    settings = get_settings()
    now = datetime.now(UTC)
    payload = {
        "sub": "viewer-demo",
        "role": "viewer",
        "iat": int(now.timestamp()),
        "exp": int((now + timedelta(minutes=10)).timestamp()),
        "aud": "other-audience",
        "iss": settings.jwt_issuer,
    }
    bad_aud = jwt.encode(payload, settings.jwt_secret, algorithm="HS256")
    assert client.get("/alerts", headers={"Authorization": f"Bearer {bad_aud}"}).status_code == 401
    payload["aud"] = settings.jwt_audience
    payload["iss"] = "other-issuer"
    bad_iss = jwt.encode(payload, settings.jwt_secret, algorithm="HS256")
    assert client.get("/alerts", headers={"Authorization": f"Bearer {bad_iss}"}).status_code == 401


def test_production_refuses_the_default_jwt_secret(monkeypatch):
    monkeypatch.setenv("APP_ENV", "production")
    monkeypatch.setenv("JWT_SECRET", DEFAULT_JWT_SECRET)
    get_settings.cache_clear()
    with pytest.raises(RuntimeError, match="JWT_SECRET"):
        create_app()
    get_settings.cache_clear()


def test_rate_limit_returns_429_with_retry_after(client, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_PRINCIPAL_REQUESTS", "2")
    monkeypatch.setenv("RATE_LIMIT_IP_REQUESTS", "50")
    get_settings.cache_clear()
    from detector.rate_limit import limiter_from_settings

    client.app.state.rate_limiter = limiter_from_settings()
    headers = {"X-API-Key": "test-key"}
    assert client.get("/alerts", headers=headers).status_code == 200
    assert client.get("/alerts", headers=headers).status_code == 200
    limited = client.get("/alerts", headers=headers)
    assert limited.status_code == 429
    assert limited.headers["Retry-After"]
    assert int(limited.headers["Retry-After"]) >= 1


def test_rate_limit_is_also_applied_per_ip(client, monkeypatch):
    monkeypatch.setenv("RATE_LIMIT_PRINCIPAL_REQUESTS", "50")
    monkeypatch.setenv("RATE_LIMIT_IP_REQUESTS", "2")
    get_settings.cache_clear()
    from detector.rate_limit import limiter_from_settings

    client.app.state.rate_limiter = limiter_from_settings()
    assert client.get("/alerts").status_code == 401
    assert client.get("/alerts").status_code == 401
    limited = client.get("/alerts")
    assert limited.status_code == 429
    assert "Retry-After" in limited.headers


def test_rate_limit_fails_open_when_backend_is_down(client):
    class Boom:
        def hit(self, key, limit, window_seconds):
            raise RuntimeError("backend down")

    client.app.state.rate_limiter.backend = Boom()
    response = client.get("/alerts", headers={"X-API-Key": "test-key"})
    assert response.status_code == 200
