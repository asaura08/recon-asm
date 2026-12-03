from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager

import psycopg
from fastapi import FastAPI, Request
from fastapi.responses import JSONResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

from app.api.health import compatibility_router
from app.api.health import router as health_router
from app.api.routes import router as api_router
from app.core.api_settings import APISettings
from app.core.outbox import run_alert_dispatcher
from app.core.security import OriginGuardMiddleware, SecurityHeadersMiddleware
from recon_asm import __version__


def create_app(settings: APISettings | None = None) -> FastAPI:
    resolved_settings = settings or APISettings.from_env()

    @asynccontextmanager
    async def lifespan(_: FastAPI) -> AsyncIterator[None]:
        alert_task: asyncio.Task[None] | None = None
        if resolved_settings.webhook_url is not None:
            alert_task = asyncio.create_task(
                run_alert_dispatcher(resolved_settings),
                name="alert-outbox-dispatcher",
            )
        try:
            yield
        finally:
            if alert_task is not None:
                alert_task.cancel()
                await asyncio.gather(alert_task, return_exceptions=True)

    application = FastAPI(
        title="Recon ASM API",
        version=__version__,
        lifespan=lifespan,
        docs_url="/docs" if resolved_settings.docs_enabled else None,
        redoc_url=None,
        openapi_url=("/api/openapi.json" if resolved_settings.docs_enabled else None),
    )
    application.state.api_settings = resolved_settings
    application.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=list(resolved_settings.allowed_hosts),
    )
    application.add_middleware(
        OriginGuardMiddleware,
        allowed_hosts=resolved_settings.allowed_hosts,
    )
    application.add_middleware(SecurityHeadersMiddleware)
    application.include_router(health_router)
    application.include_router(compatibility_router)
    application.include_router(api_router)

    @application.exception_handler(psycopg.Error)
    async def database_error_handler(
        _: Request,
        __: psycopg.Error,
    ) -> JSONResponse:
        return JSONResponse(
            status_code=503,
            content={"detail": "Database unavailable"},
        )

    return application


app = create_app()
