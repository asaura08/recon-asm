from __future__ import annotations

import asyncio
from collections.abc import AsyncIterator, Sequence
from datetime import UTC, datetime
from typing import Any
from uuid import UUID

import httpx

from app.api.models import (
    Endpoint,
    Page,
    Program,
    ProgramActionResponse,
)
from app.core.api_settings import APISettings
from app.db.api_repository import APIRepository, ProgramControlState, Row, get_api_repository
from app.main import create_app

TOKEN = "test-api-token-with-sufficient-entropy"
PROGRAM_ID = UUID("00000000-0000-0000-0000-000000000001")
REVISION_ID = UUID("00000000-0000-0000-0000-000000000002")
JOB_ID = UUID("00000000-0000-0000-0000-000000000003")
WEB_ASSET_ID = UUID("00000000-0000-0000-0000-000000000004")
ENDPOINT_ID = UUID("00000000-0000-0000-0000-000000000005")
NOW = datetime(2026, 9, 29, 12, tzinfo=UTC)


class FakeRepository:
    def __init__(self) -> None:
        self.program_filters: tuple[int, int, bool | None, str | None] | None = None
        self.endpoint_filters: (
            tuple[
                int,
                int,
                str | None,
                UUID | None,
                bool | None,
                bool | None,
                str | None,
            ]
            | None
        ) = None
        self.control_state = ProgramControlState(True, True, REVISION_ID)
        self.scan_queued = False

    async def ping(self) -> bool:
        return True

    async def list_programs(
        self,
        *,
        page: int,
        page_size: int,
        enabled: bool | None,
        query: str | None,
    ) -> Page[Program]:
        self.program_filters = (page, page_size, enabled, query)
        return Page[Program](
            items=[
                Program(
                    id=PROGRAM_ID,
                    slug="acme",
                    name="Acme",
                    enabled=True,
                    paused_reason=None,
                    revision=1,
                    config_sha256="a" * 64,
                    published_at=NOW,
                    last_job_at=NOW,
                    asset_count=3,
                    open_finding_count=1,
                )
            ],
            page=page,
            page_size=page_size,
            total=1,
        )

    async def pause_program(
        self,
        actor: str,
        slug: str,
        reason: str,
    ) -> ProgramActionResponse | None:
        if slug != "acme":
            return None
        return ProgramActionResponse(
            program=slug,
            enabled=False,
            paused_reason=f"manual:{reason}",
        )

    async def list_endpoints(
        self,
        *,
        page: int,
        page_size: int,
        program: str | None,
        web_asset_id: UUID | None,
        active: bool | None,
        interesting: bool | None,
        query: str | None,
    ) -> Page[Endpoint]:
        self.endpoint_filters = (
            page,
            page_size,
            program,
            web_asset_id,
            active,
            interesting,
            query,
        )
        return Page[Endpoint](
            items=[
                Endpoint(
                    id=ENDPOINT_ID,
                    program_id=PROGRAM_ID,
                    program="acme",
                    web_asset_id=WEB_ASSET_ID,
                    canonical_origin="https://api.acme.test",
                    canonical_key="GET https://api.acme.test/graphql",
                    path="/graphql",
                    method="GET",
                    parameter_names=["query"],
                    content_type="application/json",
                    first_seen=NOW,
                    last_seen=NOW,
                    active=True,
                    metadata={},
                )
            ],
            page=page,
            page_size=page_size,
            total=1,
        )

    async def resume_program(self, actor: str, slug: str) -> ProgramActionResponse | None:
        if slug != "acme":
            return None
        return ProgramActionResponse(
            program=slug,
            enabled=True,
            paused_reason=None,
        )

    async def program_control_state(self, slug: str) -> ProgramControlState:
        if slug != "acme":
            return ProgramControlState(False, False, None)
        return self.control_state

    async def enqueue_manual_scan(self, slug: str, reason: str) -> UUID | None:
        self.scan_queued = True
        return JOB_ID if slug == "acme" and reason else None


class ManualScanAliasRepository(APIRepository):
    def __init__(self) -> None:
        self.query: str | None = None
        self.params: Sequence[object] = ()

    async def _row(
        self,
        query: str,
        params: Sequence[object] = (),
    ) -> Row | None:
        self.query = query
        self.params = params
        return {"job_id": JOB_ID}


def _settings() -> APISettings:
    return APISettings(
        database_host="postgres",
        database_port=5432,
        database_name="asm",
        database_user="asm_api",
        database_password="database-test-password",
        api_token=TOKEN,
        allowed_hosts=("testserver", "localhost", "127.0.0.1", "api"),
    )


def _application(repository: FakeRepository):
    application = create_app(_settings())

    async def repository_override() -> AsyncIterator[FakeRepository]:
        yield repository

    application.dependency_overrides[get_api_repository] = repository_override
    return application


async def _request(
    repository: FakeRepository,
    method: str,
    path: str,
    **kwargs: Any,
) -> httpx.Response:
    transport = httpx.ASGITransport(app=_application(repository))
    async with httpx.AsyncClient(
        transport=transport,
        base_url="http://testserver",
    ) as client:
        return await client.request(method, path, **kwargs)


def _authorization() -> dict[str, str]:
    return {"Authorization": f"Bearer {TOKEN}"}


async def test_health_is_public_and_has_security_headers() -> None:
    response = await _request(FakeRepository(), "GET", "/health/live")

    assert response.status_code == 200
    assert response.json() == {"status": "ok"}
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["x-content-type-options"] == "nosniff"
    assert response.headers["x-frame-options"] == "DENY"


async def test_data_routes_require_valid_bearer_token() -> None:
    repository = FakeRepository()
    missing = await _request(repository, "GET", "/api/v1/programs")
    invalid = await _request(
        repository,
        "GET",
        "/api/v1/programs",
        headers={"Authorization": "Bearer wrong-token"},
    )

    assert missing.status_code == 401
    assert missing.headers["www-authenticate"] == "Bearer"
    assert invalid.status_code == 401


async def test_program_filters_and_pagination_are_forwarded() -> None:
    repository = FakeRepository()
    response = await _request(
        repository,
        "GET",
        "/api/v1/programs?page=2&page_size=10&enabled=true&q=acme",
        headers=_authorization(),
    )

    assert response.status_code == 200
    assert response.json()["page"] == 2
    assert response.json()["page_size"] == 10
    assert response.json()["total"] == 1
    assert response.json()["items"][0]["slug"] == "acme"
    assert repository.program_filters == (2, 10, True, "acme")


async def test_endpoint_filters_and_pagination_are_forwarded() -> None:
    repository = FakeRepository()
    response = await _request(
        repository,
        "GET",
        (
            f"/api/v1/endpoints?page=2&page_size=50&program=acme"
            f"&web_asset_id={WEB_ASSET_ID}&active=true&interesting=true&q=graphql"
        ),
        headers=_authorization(),
    )

    assert response.status_code == 200
    assert response.json()["items"][0]["path"] == "/graphql"
    assert repository.endpoint_filters == (
        2,
        50,
        "acme",
        WEB_ASSET_ID,
        True,
        True,
        "graphql",
    )


async def test_host_and_origin_guards_reject_untrusted_browser_requests() -> None:
    repository = FakeRepository()
    bad_host = await _request(
        repository,
        "GET",
        "/health/live",
        headers={"Host": "attacker.invalid"},
    )
    bad_origin = await _request(
        repository,
        "GET",
        "/health/live",
        headers={"Origin": "https://attacker.invalid"},
    )
    trusted_origin = await _request(
        repository,
        "GET",
        "/health/live",
        headers={"Origin": "http://localhost:8080"},
    )

    assert bad_host.status_code == 400
    assert bad_origin.status_code == 403
    assert trusted_origin.status_code == 200


async def test_readiness_checks_the_database_dependency() -> None:
    response = await _request(FakeRepository(), "GET", "/api/v1/health/ready")

    assert response.status_code == 200
    assert response.json() == {"status": "ready"}


async def test_pause_and_manual_scan_only_change_durable_control_state() -> None:
    repository = FakeRepository()
    pause = await _request(
        repository,
        "POST",
        "/api/v1/programs/acme/pause",
        headers=_authorization(),
        json={"reason": "triage"},
    )
    scan = await _request(
        repository,
        "POST",
        "/api/v1/programs/acme/scan",
        headers=_authorization(),
        json={"reason": "operator request"},
    )

    assert pause.status_code == 200
    assert pause.json()["paused_reason"] == "manual:triage"
    assert scan.status_code == 202
    assert scan.json() == {
        "program": "acme",
        "job_id": str(JOB_ID),
        "state": "queued",
    }
    assert repository.scan_queued is True


async def test_paused_program_cannot_queue_manual_scan() -> None:
    repository = FakeRepository()
    repository.control_state = ProgramControlState(True, False, REVISION_ID)
    response = await _request(
        repository,
        "POST",
        "/api/v1/programs/acme/scan",
        headers=_authorization(),
        json={"reason": "operator request"},
    )

    assert response.status_code == 409
    assert repository.scan_queued is False


async def test_repository_reads_manual_scan_function_alias() -> None:
    repository = ManualScanAliasRepository()

    result = await repository.enqueue_manual_scan("acme", "operator request")

    assert result == JOB_ID
    assert repository.query == "SELECT asm_api_enqueue_scan(%s, %s) AS job_id"
    assert repository.params == ("acme", "operator request")


def test_expected_routes_exist_without_scanner_execution_endpoints() -> None:
    application = create_app(_settings())
    paths = set(application.openapi()["paths"])

    assert {
        "/api/v1/overview",
        "/api/v1/system/status",
        "/api/v1/programs",
        "/api/v1/programs/{slug}/config",
        "/api/v1/programs/{slug}/config/preview",
        "/api/v1/assets",
        "/api/v1/web-assets",
        "/api/v1/endpoints",
        "/api/v1/findings",
        "/api/v1/events",
        "/api/v1/runs",
        "/api/v1/jobs",
        "/api/v1/annotations",
        "/api/v1/audit-actions",
        "/api/v1/scan-plans",
        "/api/v1/scope-imports/preview",
        "/api/v1/scope-imports/publish",
        "/api/v1/health/live",
        "/api/v1/health/ready",
    } <= paths
    assert not any("nuclei" in path or "subfinder" in path for path in paths)


def test_async_repository_override_does_not_block_event_loop() -> None:
    repository = FakeRepository()

    async def run_ping() -> bool:
        await asyncio.sleep(0)
        return await repository.ping()

    assert asyncio.run(run_ping()) is True
