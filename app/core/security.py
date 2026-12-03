from __future__ import annotations

from urllib.parse import urlsplit

from starlette.datastructures import MutableHeaders
from starlette.responses import PlainTextResponse
from starlette.types import ASGIApp, Message, Receive, Scope, Send


class SecurityHeadersMiddleware:
    """Add browser and cache protections to every HTTP response."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        if scope["type"] != "http":
            await self.app(scope, receive, send)
            return

        path = str(scope.get("path", ""))
        protected_path = path.startswith("/api/") or path.startswith("/health/")

        async def send_with_headers(message: Message) -> None:
            if message["type"] == "http.response.start" and protected_path:
                headers = MutableHeaders(scope=message)
                headers["cache-control"] = "no-store"
                headers["content-security-policy"] = (
                    "default-src 'none'; frame-ancestors 'none'; base-uri 'none'"
                )
                headers["permissions-policy"] = (
                    "camera=(), geolocation=(), microphone=(), payment=(), usb=()"
                )
                headers["referrer-policy"] = "no-referrer"
                headers["x-content-type-options"] = "nosniff"
                headers["x-frame-options"] = "DENY"
                headers["x-permitted-cross-domain-policies"] = "none"
            await send(message)

        await self.app(scope, receive, send_with_headers)


class OriginGuardMiddleware:
    """Reject cross-origin browser requests outside the Host allowlist."""

    def __init__(self, app: ASGIApp, allowed_hosts: tuple[str, ...]) -> None:
        self.app = app
        self.allowed_hosts = {
            host.removeprefix("[").removesuffix("]").lower() for host in allowed_hosts
        }

    async def __call__(
        self,
        scope: Scope,
        receive: Receive,
        send: Send,
    ) -> None:
        if scope["type"] in {"http", "websocket"}:
            headers = dict(scope.get("headers", []))
            raw_origin = headers.get(b"origin")
            if raw_origin is not None:
                try:
                    origin = urlsplit(raw_origin.decode("ascii"))
                except (UnicodeDecodeError, ValueError):
                    origin = urlsplit("")
                if (
                    origin.scheme not in {"http", "https"}
                    or origin.hostname is None
                    or origin.hostname.lower() not in self.allowed_hosts
                ):
                    if scope["type"] == "websocket":
                        await send(
                            {
                                "type": "websocket.close",
                                "code": 1008,
                                "reason": "Origin not allowed",
                            }
                        )
                    else:
                        response = PlainTextResponse(
                            "Origin not allowed",
                            status_code=403,
                        )
                        await response(scope, receive, send)
                    return
        await self.app(scope, receive, send)
