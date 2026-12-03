from __future__ import annotations

import asyncio
import hashlib
import hmac
import json
import mimetypes
import os
import secrets
import time
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit

import httpx
from fastapi import FastAPI, HTTPException, Request, Response, status
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from starlette.middleware.trustedhost import TrustedHostMiddleware

COOKIE_NAME = "asm_console_session"
SESSION_MAX_AGE = 12 * 60 * 60
MAX_PROXY_BODY = 8 * 1024 * 1024
STATIC_ROOT = Path(os.getenv("ASM_CONSOLE_STATIC_DIR", "/app/console/dist"))
STATIC_ROOT_RESOLVED = STATIC_ROOT.resolve()


@dataclass(frozen=True, slots=True)
class ConsoleSettings:
    api_base_url: str
    api_token: str
    allowed_hosts: tuple[str, ...]

    @classmethod
    def from_env(cls) -> ConsoleSettings:
        api_base_url = os.getenv("ASM_API_BASE_URL", "http://api-ui:8000").rstrip("/")
        parsed = urlsplit(api_base_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            raise RuntimeError("ASM_API_BASE_URL must be an absolute HTTP(S) URL")
        token_path = Path(os.getenv("ASM_API_TOKEN_FILE", "/run/secrets/api_token"))
        token = token_path.read_text(encoding="utf-8").strip()
        if len(token) < 24:
            raise RuntimeError("console API token is missing or too short")
        allowed_hosts = tuple(
            part.strip()
            for part in os.getenv("ASM_CONSOLE_ALLOWED_HOSTS", "localhost,127.0.0.1,[::1]").split(
                ","
            )
            if part.strip()
        )
        return cls(api_base_url=api_base_url, api_token=token, allowed_hosts=allowed_hosts)


def _signature(secret: str, purpose: str, value: str) -> str:
    return hmac.new(
        secret.encode("utf-8"),
        f"{purpose}:{value}".encode(),
        hashlib.sha256,
    ).hexdigest()


def _new_session(settings: ConsoleSettings) -> tuple[str, str]:
    nonce = f"{int(time.time())}.{secrets.token_urlsafe(32)}"
    cookie = f"{nonce}.{_signature(settings.api_token, 'session', nonce)}"
    return cookie, _signature(settings.api_token, "csrf", nonce)


def _session_nonce(settings: ConsoleSettings, value: str | None) -> str | None:
    if not value or value.count(".") < 2:
        return None
    nonce, supplied = value.rsplit(".", 1)
    expected = _signature(settings.api_token, "session", nonce)
    if not hmac.compare_digest(supplied, expected):
        return None
    issued_raw, _ = nonce.split(".", 1)
    try:
        issued = int(issued_raw)
    except ValueError:
        return None
    now = int(time.time())
    return nonce if now - SESSION_MAX_AGE <= issued <= now + 300 else None


def _require_session(request: Request, settings: ConsoleSettings) -> str:
    nonce = _session_nonce(settings, request.cookies.get(COOKIE_NAME))
    if nonce is None:
        raise HTTPException(status.HTTP_401_UNAUTHORIZED, "Console session is missing")
    return nonce


def _require_csrf(request: Request, settings: ConsoleSettings, nonce: str) -> None:
    supplied = request.headers.get("x-csrf-token", "")
    expected = _signature(settings.api_token, "csrf", nonce)
    if not hmac.compare_digest(supplied, expected):
        raise HTTPException(status.HTTP_403_FORBIDDEN, "Invalid CSRF token")
    origin = request.headers.get("origin")
    if origin:
        parsed = urlsplit(origin)
        if parsed.scheme not in {"http", "https"} or parsed.netloc != request.url.netloc:
            raise HTTPException(status.HTTP_403_FORBIDDEN, "Invalid request origin")


def create_console(settings: ConsoleSettings | None = None) -> FastAPI:
    resolved = settings or ConsoleSettings.from_env()

    @asynccontextmanager
    async def lifespan(application: FastAPI) -> AsyncIterator[None]:
        async with httpx.AsyncClient(
            base_url=resolved.api_base_url,
            headers={
                "Authorization": f"Bearer {resolved.api_token}",
                "User-Agent": "recon-asm-console/1.0",
                "X-ASM-Actor": "ssh-console",
            },
            timeout=httpx.Timeout(30.0, connect=5.0),
        ) as client:
            application.state.api_client = client
            yield

    application = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)
    application.state.console_settings = resolved
    application.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=list(resolved.allowed_hosts),
    )

    @application.middleware("http")
    async def security_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
        response = await call_next(request)
        response.headers["cache-control"] = (
            "public, max-age=31536000, immutable"
            if request.url.path.startswith("/assets/")
            else "no-store"
        )
        response.headers["content-security-policy"] = (
            "default-src 'self'; base-uri 'none'; frame-ancestors 'none'; "
            "form-action 'self'; img-src 'self' data:; style-src 'self'; "
            "script-src 'self'; connect-src 'self'"
        )
        response.headers["permissions-policy"] = (
            "camera=(), geolocation=(), microphone=(), payment=(), usb=()"
        )
        response.headers["referrer-policy"] = "no-referrer"
        response.headers["x-content-type-options"] = "nosniff"
        response.headers["x-frame-options"] = "DENY"
        return response

    @application.get("/health")
    async def health() -> dict[str, str]:
        return {"status": "ok"}

    @application.get("/console/session")
    async def console_session(response: Response) -> dict[str, str]:
        cookie, csrf = _new_session(resolved)
        response.set_cookie(
            COOKIE_NAME,
            cookie,
            max_age=SESSION_MAX_AGE,
            httponly=True,
            secure=False,
            samesite="strict",
            path="/",
        )
        return {"csrf_token": csrf, "actor": "ssh-console"}

    @application.api_route(
        "/api/v1/{api_path:path}",
        methods=["GET", "POST", "PUT", "PATCH", "DELETE"],
    )
    async def proxy_api(api_path: str, request: Request) -> Response:
        nonce = _require_session(request, resolved)
        if request.method not in {"GET", "HEAD", "OPTIONS"}:
            _require_csrf(request, resolved, nonce)
        body = await request.body()
        if len(body) > MAX_PROXY_BODY:
            raise HTTPException(status.HTTP_413_REQUEST_ENTITY_TOO_LARGE, "Request is too large")
        headers: dict[str, str] = {"Accept": "application/json"}
        content_type = request.headers.get("content-type")
        if content_type:
            headers["Content-Type"] = content_type
        idempotency = request.headers.get("idempotency-key")
        if idempotency:
            headers["Idempotency-Key"] = idempotency[:200]
        origin = request.headers.get("origin")
        if origin:
            headers["Origin"] = origin
        client: httpx.AsyncClient = request.app.state.api_client
        try:
            upstream = await client.request(
                request.method,
                f"/api/v1/{api_path}",
                params=request.query_params,
                content=body,
                headers=headers,
            )
        except httpx.RequestError:
            raise HTTPException(status.HTTP_502_BAD_GATEWAY, "ASM API is unavailable") from None
        response_headers = {
            "content-type": upstream.headers.get("content-type", "application/json")
        }
        return Response(
            content=upstream.content,
            status_code=upstream.status_code,
            headers=response_headers,
        )

    @application.get("/events")
    async def events(request: Request) -> StreamingResponse:
        _require_session(request, resolved)

        async def stream() -> AsyncIterator[str]:
            while True:
                if await request.is_disconnected():
                    return
                yield f"event: refresh\ndata: {json.dumps({'refresh': True})}\n\n"
                await asyncio.sleep(5)

        return StreamingResponse(stream(), media_type="text/event-stream")

    @application.get("/{path:path}")
    async def static_files(path: str) -> Response:
        relative = path or "index.html"
        candidate = (STATIC_ROOT_RESOLVED / relative).resolve()
        try:
            candidate.relative_to(STATIC_ROOT_RESOLVED)
        except ValueError:
            raise HTTPException(status.HTTP_404_NOT_FOUND) from None
        if candidate.is_file():
            media_type, _ = mimetypes.guess_type(candidate.name)
            return FileResponse(candidate, media_type=media_type)
        index = STATIC_ROOT / "index.html"
        if not index.is_file():
            return JSONResponse(
                status_code=503,
                content={"detail": "Console frontend is not built"},
            )
        return FileResponse(index, media_type="text/html")

    return application
