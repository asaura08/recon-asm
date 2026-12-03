from __future__ import annotations

import secrets
from typing import Annotated

from fastapi import Depends, HTTPException, Request, status
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer

from app.core.api_settings import APISettings

bearer_scheme = HTTPBearer(auto_error=False, scheme_name="ASM bearer token")


async def get_api_settings(request: Request) -> APISettings:
    settings: object = request.app.state.api_settings
    if not isinstance(settings, APISettings):
        raise RuntimeError("API settings are unavailable")
    return settings


APISettingsDep = Annotated[APISettings, Depends(get_api_settings)]
BearerCredentialsDep = Annotated[
    HTTPAuthorizationCredentials | None,
    Depends(bearer_scheme),
]


async def require_bearer_token(
    settings: APISettingsDep,
    credentials: BearerCredentialsDep,
) -> None:
    expected = settings.api_token
    if expected is None:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="API authentication is not configured",
        )
    supplied = credentials.credentials if credentials is not None else ""
    if not secrets.compare_digest(supplied, expected):
        raise HTTPException(
            status_code=status.HTTP_401_UNAUTHORIZED,
            detail="Invalid bearer token",
            headers={"WWW-Authenticate": "Bearer"},
        )
