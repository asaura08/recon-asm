from __future__ import annotations

from fastapi import APIRouter, Response, status

from app.api.models import HealthResponse
from app.db.api_repository import APIRepositoryDep

router = APIRouter(prefix="/api/v1/health", tags=["health"])
compatibility_router = APIRouter(prefix="/health", include_in_schema=False)


@router.get("/live")
async def live() -> HealthResponse:
    return HealthResponse(status="ok")


@router.get("/ready")
async def ready(
    repository: APIRepositoryDep,
    response: Response,
) -> HealthResponse:
    if not await repository.ping():
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return HealthResponse(status="not_ready")
    return HealthResponse(status="ready")


@compatibility_router.get("/live")
async def compatibility_live() -> HealthResponse:
    return HealthResponse(status="ok")


@compatibility_router.get("/ready")
async def compatibility_ready(
    repository: APIRepositoryDep,
    response: Response,
) -> HealthResponse:
    if not await repository.ping():
        response.status_code = status.HTTP_503_SERVICE_UNAVAILABLE
        return HealthResponse(status="not_ready")
    return HealthResponse(status="ready")
