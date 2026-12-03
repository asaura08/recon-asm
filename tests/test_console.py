from __future__ import annotations

from typing import Any

import httpx

from app.console.main import ConsoleSettings, create_console


class UpstreamClient:
    def __init__(self) -> None:
        self.requests: list[dict[str, Any]] = []

    async def request(self, method: str, path: str, **kwargs: Any) -> httpx.Response:
        self.requests.append({"method": method, "path": path, **kwargs})
        return httpx.Response(200, json={"proxied": True})


def _console() -> tuple[Any, UpstreamClient]:
    application = create_console(
        ConsoleSettings(
            api_base_url="http://api.test",
            api_token="console-test-secret-with-enough-entropy",
            allowed_hosts=("testserver",),
        )
    )
    upstream = UpstreamClient()
    application.state.api_client = upstream
    return application, upstream


async def test_console_requires_session_and_csrf_for_mutations() -> None:
    application, upstream = _console()
    transport = httpx.ASGITransport(app=application)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        missing_session = await client.get("/api/v1/overview")
        session = await client.get("/console/session")
        missing_csrf = await client.post(
            "/api/v1/programs/acme/pause",
            json={"reason": "operator test"},
        )
        accepted = await client.post(
            "/api/v1/programs/acme/pause",
            headers={"X-CSRF-Token": session.json()["csrf_token"]},
            json={"reason": "operator test"},
        )

    assert missing_session.status_code == 401
    assert session.status_code == 200
    assert session.cookies.get("asm_console_session")
    assert missing_csrf.status_code == 403
    assert accepted.status_code == 200
    assert accepted.json() == {"proxied": True}
    assert upstream.requests[0]["method"] == "POST"
    assert upstream.requests[0]["path"] == "/api/v1/programs/acme/pause"


async def test_console_rejects_cross_origin_mutation() -> None:
    application, upstream = _console()
    transport = httpx.ASGITransport(app=application)
    async with httpx.AsyncClient(transport=transport, base_url="http://testserver") as client:
        session = await client.get("/console/session")
        response = await client.post(
            "/api/v1/programs/acme/pause",
            headers={
                "X-CSRF-Token": session.json()["csrf_token"],
                "Origin": "https://attacker.invalid",
            },
            json={"reason": "operator test"},
        )

    assert response.status_code == 403
    assert upstream.requests == []
