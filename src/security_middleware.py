"""Fail-closed bearer-token authentication and role-based access control."""
from __future__ import annotations

import hmac
import json
import os
from typing import Any

from starlette.middleware.base import BaseHTTPMiddleware
from starlette.requests import Request
from starlette.responses import JSONResponse

PUBLIC_PATHS = {"/", "/health", "/openapi.json"}
READ_ONLY_METHODS = {"GET", "HEAD", "OPTIONS"}
ROLE_LEVEL = {"viewer": 1, "analyst": 2, "operator": 3, "admin": 4}


def _tokens() -> dict[str, str]:
    raw = os.getenv("NIDS_API_TOKENS", "").strip()
    if raw:
        try:
            value = json.loads(raw)
            if isinstance(value, dict):
                return {str(token): str(role).lower() for token, role in value.items()}
        except json.JSONDecodeError:
            return {}
    single = os.getenv("NIDS_API_TOKEN", "").strip()
    return {single: "admin"} if single else {}


class RoleAuthMiddleware(BaseHTTPMiddleware):
    async def dispatch(self, request: Request, call_next: Any):
        path = request.url.path
        if path in PUBLIC_PATHS or path.startswith("/metrics"):
            return await call_next(request)
        if os.getenv("NIDS_API_AUTH_DISABLED", "").lower() == "true":
            return await call_next(request)
        tokens = _tokens()
        if not tokens:
            return JSONResponse(
                status_code=503,
                content={"detail": "API authentication is not configured. Set NIDS_API_TOKEN or NIDS_API_TOKENS."},
            )
        header = request.headers.get("authorization", "")
        scheme, _, supplied = header.partition(" ")
        if scheme.lower() != "bearer" or not supplied:
            return JSONResponse(status_code=401, content={"detail": "Bearer token required"})
        role = next((value for token, value in tokens.items() if hmac.compare_digest(token, supplied)), None)
        if role not in ROLE_LEVEL:
            return JSONResponse(status_code=401, content={"detail": "Invalid bearer token"})
        required = "viewer"
        if request.method not in READ_ONLY_METHODS:
            required = "operator"
        if path.endswith("/feedback"):
            required = "analyst"
        if path.startswith("/config") and request.method not in READ_ONLY_METHODS:
            required = "admin"
        if ROLE_LEVEL[role] < ROLE_LEVEL[required]:
            return JSONResponse(status_code=403, content={"detail": f"{required} role required"})
        request.state.nids_role = role
        return await call_next(request)


def install_security(app: Any) -> None:
    app.add_middleware(RoleAuthMiddleware)
