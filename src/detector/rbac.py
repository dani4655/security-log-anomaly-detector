"""Declarative route-to-role policy.

Every private route has one minimum role. Higher roles inherit lower ones:
admin can call analyst and viewer routes, and analyst can call viewer routes.
The API key is a service account with the admin role.
"""

from __future__ import annotations

from enum import StrEnum

from fastapi import HTTPException, Request, status

from detector.auth_log import log_auth_event


class Role(StrEnum):
    VIEWER = "viewer"
    ANALYST = "analyst"
    ADMIN = "admin"


ROLE_RANK: dict[Role, int] = {
    Role.VIEWER: 1,
    Role.ANALYST: 2,
    Role.ADMIN: 3,
}

# (method, route template) -> minimum role. Path templates match FastAPI routes.
ROUTE_MIN_ROLE: dict[tuple[str, str], Role] = {
    ("GET", "/alerts"): Role.VIEWER,
    ("GET", "/alerts/{alert_id}"): Role.VIEWER,
    ("GET", "/badges/{badge_id}/profile"): Role.VIEWER,
    ("GET", "/model/metrics"): Role.VIEWER,
    ("GET", "/model/drift"): Role.VIEWER,
    ("GET", "/model/versions"): Role.VIEWER,
    ("GET", "/patrols/routes"): Role.VIEWER,
    ("GET", "/patrols/shifts"): Role.VIEWER,
    ("GET", "/patrols/shifts/{shift_id}"): Role.VIEWER,
    ("GET", "/patrols/guards/{badge_id}/summary"): Role.VIEWER,
    ("GET", "/suppressions"): Role.VIEWER,
    ("GET", "/webhooks"): Role.VIEWER,
    ("GET", "/webhooks/deliveries"): Role.VIEWER,
    ("POST", "/alerts/{alert_id}/investigation"): Role.ANALYST,
    ("PATCH", "/alerts/{alert_id}"): Role.ANALYST,
    ("POST", "/events"): Role.ADMIN,
    ("POST", "/events/upload"): Role.ADMIN,
    ("POST", "/model/train"): Role.ADMIN,
    ("POST", "/suppressions"): Role.ADMIN,
    ("DELETE", "/suppressions/{suppression_id}"): Role.ADMIN,
    ("POST", "/patrols/routes"): Role.ADMIN,
    ("POST", "/webhooks"): Role.ADMIN,
    ("PATCH", "/webhooks/{webhook_id}"): Role.ADMIN,
    ("DELETE", "/webhooks/{webhook_id}"): Role.ADMIN,
    ("POST", "/webhooks/deliveries/{delivery_id}/replay"): Role.ADMIN,
    ("POST", "/webhooks/dispatch-once"): Role.ADMIN,
    ("POST", "/webhooks/escalate-once"): Role.ADMIN,
}


def parse_role(value: str) -> Role:
    try:
        return Role(value)
    except ValueError as exc:
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid token role",
        ) from exc


def role_allows(actual: Role, minimum: Role) -> bool:
    return ROLE_RANK[actual] >= ROLE_RANK[minimum]


def route_template(request: Request) -> str:
    route = request.scope.get("route")
    path = getattr(route, "path", None)
    if isinstance(path, str) and path:
        return path
    return request.url.path


def minimum_role_for(method: str, path: str) -> Role:
    minimum = ROUTE_MIN_ROLE.get((method.upper(), path))
    if minimum is None:
        raise HTTPException(
            status_code=status.HTTP_500_INTERNAL_SERVER_ERROR,
            detail="Route is missing an access policy",
        )
    return minimum


def enforce_route_role(request: Request, role: Role, subject: str) -> None:
    path = route_template(request)
    minimum = minimum_role_for(request.method, path)
    if role_allows(role, minimum):
        return
    client_host = request.client.host if request.client is not None else "unknown"
    log_auth_event(
        "auth_denied",
        reason="insufficient_role",
        path=path,
        method=request.method,
        subject=subject,
        role=role.value,
        required_role=minimum.value,
        client_ip=client_host,
    )
    raise HTTPException(
        status_code=status.HTTP_403_FORBIDDEN,
        detail="Insufficient role",
    )
