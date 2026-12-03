from __future__ import annotations

import asyncio
from typing import Annotated
from uuid import UUID

import psycopg
from fastapi import APIRouter, Depends, Header, HTTPException, Path, Query, status

from app.api.config_control import preview_program_config, queue_program_config
from app.api.models import (
    Annotation,
    AnnotationRequest,
    Asset,
    AssetKind,
    AuditAction,
    Endpoint,
    Event,
    EventState,
    Finding,
    FindingStatus,
    FindingUpdateRequest,
    Job,
    JobActionResponse,
    JobStage,
    JobState,
    Overview,
    Page,
    PauseRequest,
    Program,
    ProgramActionResponse,
    ProgramConfigPreview,
    ProgramConfigPreviewRequest,
    ProgramConfigPublishRequest,
    ProgramConfigPublishResponse,
    ProgramConfigResponse,
    ReasonRequest,
    Run,
    RunStatus,
    ScanPlan,
    ScanPlanExecution,
    ScanPlanRequest,
    ScanQueuedResponse,
    ScanRequest,
    ScopePreview,
    ScopePreviewRequest,
    ScopePublishRequest,
    ScopePublishResponse,
    Severity,
    SystemStatus,
    WebAsset,
)
from app.api.scope_control import preview_scope, queue_scope_publish
from app.core.auth import APISettingsDep, require_bearer_token
from app.db.api_repository import APIRepositoryDep
from recon_asm import __version__

PageNumber = Annotated[int, Query(ge=1)]
PageSize = Annotated[int, Query(ge=1, le=200)]
ProgramFilter = Annotated[
    str | None,
    Query(min_length=1, max_length=63, pattern=r"^[a-z0-9][a-z0-9_-]{0,62}$"),
]
SearchFilter = Annotated[str | None, Query(min_length=1, max_length=200)]
ProgramSlug = Annotated[
    str,
    Path(min_length=1, max_length=63, pattern=r"^[a-z0-9][a-z0-9_-]{0,62}$"),
]
ActorHeader = Annotated[str | None, Header(alias="X-ASM-Actor", max_length=200)]
SubjectPath = Annotated[
    str,
    Path(pattern=r"^(program|asset|web_asset|event|finding|job)$"),
]


def _actor(value: str | None) -> str:
    cleaned = (value or "api").strip()
    return cleaned or "api"


def _nuclei_allowlist_configured(settings: APISettingsDep) -> bool:
    try:
        return any(
            line.strip() and not line.lstrip().startswith("#")
            for line in settings.nuclei_allowlist.read_text(encoding="utf-8").splitlines()
        )
    except OSError:
        return False


router = APIRouter(
    prefix="/api/v1",
    dependencies=[Depends(require_bearer_token)],
)


@router.get("/overview", tags=["overview"])
async def get_overview(
    repository: APIRepositoryDep,
    program: ProgramFilter = None,
) -> Overview:
    return await repository.overview(program)


@router.get("/system/status", tags=["overview"])
async def get_system_status(settings: APISettingsDep) -> SystemStatus:
    try:
        templates = sum(
            1
            for line in settings.nuclei_allowlist.read_text(encoding="utf-8").splitlines()
            if line.strip() and not line.lstrip().startswith("#")
        )
    except OSError:
        templates = 0
    return SystemStatus(
        version=__version__,
        build_sha=settings.build_sha,
        webhook_configured=settings.webhook_url is not None,
        nuclei_allowlist_templates=templates,
        docs_enabled=settings.docs_enabled,
    )


@router.get("/programs", tags=["programs"])
async def list_programs(
    repository: APIRepositoryDep,
    page: PageNumber = 1,
    page_size: PageSize = 50,
    enabled: Annotated[bool | None, Query()] = None,
    q: SearchFilter = None,
) -> Page[Program]:
    return await repository.list_programs(
        page=page,
        page_size=page_size,
        enabled=enabled,
        query=q,
    )


@router.get("/assets", tags=["assets"])
async def list_assets(
    repository: APIRepositoryDep,
    page: PageNumber = 1,
    page_size: PageSize = 50,
    program: ProgramFilter = None,
    kind: Annotated[AssetKind | None, Query()] = None,
    active: Annotated[bool | None, Query()] = None,
    q: SearchFilter = None,
) -> Page[Asset]:
    return await repository.list_assets(
        page=page,
        page_size=page_size,
        program=program,
        kind=kind,
        active=active,
        query=q,
    )


@router.get("/web-assets", tags=["assets"])
async def list_web_assets(
    repository: APIRepositoryDep,
    page: PageNumber = 1,
    page_size: PageSize = 50,
    program: ProgramFilter = None,
    active: Annotated[bool | None, Query()] = None,
    q: SearchFilter = None,
) -> Page[WebAsset]:
    return await repository.list_web_assets(
        page=page,
        page_size=page_size,
        program=program,
        active=active,
        query=q,
    )


@router.get("/endpoints", tags=["assets"])
async def list_endpoints(
    repository: APIRepositoryDep,
    page: PageNumber = 1,
    page_size: PageSize = 50,
    program: ProgramFilter = None,
    web_asset_id: Annotated[UUID | None, Query()] = None,
    active: Annotated[bool | None, Query()] = None,
    interesting: Annotated[bool | None, Query()] = None,
    q: SearchFilter = None,
) -> Page[Endpoint]:
    return await repository.list_endpoints(
        page=page,
        page_size=page_size,
        program=program,
        web_asset_id=web_asset_id,
        active=active,
        interesting=interesting,
        query=q,
    )


@router.get("/findings", tags=["findings"])
async def list_findings(
    repository: APIRepositoryDep,
    page: PageNumber = 1,
    page_size: PageSize = 50,
    program: ProgramFilter = None,
    severity: Annotated[Severity | None, Query()] = None,
    finding_status: Annotated[
        FindingStatus | None,
        Query(alias="status"),
    ] = None,
    minimum_confidence: Annotated[
        float | None,
        Query(alias="min_confidence", ge=0, le=1),
    ] = None,
) -> Page[Finding]:
    return await repository.list_findings(
        page=page,
        page_size=page_size,
        program=program,
        severity=severity,
        finding_status=finding_status,
        minimum_confidence=minimum_confidence,
    )


@router.get("/events", tags=["events"])
async def list_events(
    repository: APIRepositoryDep,
    page: PageNumber = 1,
    page_size: PageSize = 50,
    program: ProgramFilter = None,
    event_state: Annotated[
        EventState | None,
        Query(alias="state"),
    ] = None,
    minimum_score: Annotated[
        int | None,
        Query(alias="min_score", ge=0, le=100),
    ] = None,
) -> Page[Event]:
    return await repository.list_events(
        page=page,
        page_size=page_size,
        program=program,
        event_state=event_state,
        minimum_score=minimum_score,
    )


@router.get("/runs", tags=["operations"])
async def list_runs(
    repository: APIRepositoryDep,
    page: PageNumber = 1,
    page_size: PageSize = 50,
    program: ProgramFilter = None,
    run_status: Annotated[
        RunStatus | None,
        Query(alias="status"),
    ] = None,
    kind: Annotated[str | None, Query(min_length=1, max_length=100)] = None,
) -> Page[Run]:
    return await repository.list_runs(
        page=page,
        page_size=page_size,
        program=program,
        run_status=run_status,
        kind=kind,
    )


@router.get("/jobs", tags=["operations"])
async def list_jobs(
    repository: APIRepositoryDep,
    page: PageNumber = 1,
    page_size: PageSize = 50,
    program: ProgramFilter = None,
    job_state: Annotated[
        JobState | None,
        Query(alias="state"),
    ] = None,
    stage: Annotated[JobStage | None, Query()] = None,
) -> Page[Job]:
    return await repository.list_jobs(
        page=page,
        page_size=page_size,
        program=program,
        job_state=job_state,
        stage=stage,
    )


@router.get("/programs/{slug}/config", tags=["programs"])
async def get_program_config(
    slug: ProgramSlug,
    repository: APIRepositoryDep,
) -> ProgramConfigResponse:
    result = await repository.get_program_config(slug)
    if result is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Program configuration not found")
    return result


@router.post("/programs/{slug}/config/preview", tags=["programs"])
async def preview_program_configuration(
    slug: ProgramSlug,
    body: ProgramConfigPreviewRequest,
    settings: APISettingsDep,
) -> ProgramConfigPreview:
    try:
        return await asyncio.to_thread(
            preview_program_config,
            slug,
            body.config,
            settings.programs_dir,
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from None


@router.put(
    "/programs/{slug}/config",
    tags=["programs"],
    status_code=status.HTTP_202_ACCEPTED,
)
async def publish_program_configuration(
    slug: ProgramSlug,
    body: ProgramConfigPublishRequest,
    settings: APISettingsDep,
    repository: APIRepositoryDep,
    actor: ActorHeader = None,
) -> ProgramConfigPublishResponse:
    try:
        preview, filename = await asyncio.to_thread(
            queue_program_config,
            slug,
            body.config,
            body.expected_current_sha256,
            settings.programs_dir,
            settings.scope_inbox_dir,
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from None
    except RuntimeError as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    await repository.record_action(
        actor=_actor(actor),
        action="program.config_publish_queued",
        subject_type="program",
        subject_id=None,
        reason=body.reason,
        details={
            "program": slug,
            "config_sha256": preview.proposed_sha256,
            "changed_sections": preview.changed_sections,
        },
    )
    return ProgramConfigPublishResponse(program=slug, filename=filename)


@router.get("/annotations", tags=["triage"])
async def list_annotations(
    repository: APIRepositoryDep,
    page: PageNumber = 1,
    page_size: PageSize = 100,
    subject_type: Annotated[
        str | None,
        Query(pattern=r"^(program|asset|web_asset|event|finding|job)$"),
    ] = None,
) -> Page[Annotation]:
    return await repository.list_annotations(
        page=page,
        page_size=page_size,
        subject_type=subject_type,
    )


@router.get("/audit-actions", tags=["operations"])
async def list_audit_actions(
    repository: APIRepositoryDep,
    page: PageNumber = 1,
    page_size: PageSize = 100,
) -> Page[AuditAction]:
    return await repository.list_audit_actions(page=page, page_size=page_size)


@router.put("/annotations/{subject_type}/{subject_id}", tags=["triage"])
async def put_annotation(
    subject_type: SubjectPath,
    subject_id: UUID,
    body: AnnotationRequest,
    repository: APIRepositoryDep,
    actor: ActorHeader = None,
) -> Annotation:
    result = await repository.put_annotation(
        actor=_actor(actor),
        subject_type=subject_type,
        subject_id=subject_id,
        triage_state=body.triage_state,
        note=body.note,
        tags=sorted({tag.strip().lower() for tag in body.tags if tag.strip()}),
        expected_version=body.expected_version,
        reason=body.reason,
    )
    if result is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Annotation changed after it was loaded; refresh and retry",
        )
    return result


@router.patch("/findings/{finding_id}", tags=["findings"])
async def update_finding(
    finding_id: UUID,
    body: FindingUpdateRequest,
    repository: APIRepositoryDep,
    actor: ActorHeader = None,
) -> dict[str, object]:
    try:
        changed = await repository.update_finding_status(
            actor=_actor(actor),
            finding_id=finding_id,
            finding_status=body.status,
            reason=body.reason,
        )
    except psycopg.errors.RaiseException as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc).splitlines()[0]) from None
    if not changed:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Finding not found")
    return {"finding_id": finding_id, "status": body.status}


@router.post("/scan-plans", tags=["operations"], status_code=status.HTTP_201_CREATED)
async def create_scan_plan(
    body: ScanPlanRequest,
    repository: APIRepositoryDep,
    settings: APISettingsDep,
    actor: ActorHeader = None,
) -> ScanPlan:
    if body.stage in {
        JobStage.NUCLEI_SCAN,
        JobStage.VALIDATE_FINDING,
    } and not _nuclei_allowlist_configured(settings):
        raise HTTPException(status.HTTP_409_CONFLICT, "Nuclei safe-template allowlist is empty")
    try:
        plan = await repository.create_scan_plan(
            actor=_actor(actor),
            program=body.program,
            stage=body.stage.value,
            subject_type=body.subject_type.value,
            subject_id=body.subject_id,
            reason=body.reason,
        )
    except psycopg.errors.RaiseException as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc).splitlines()[0]) from None
    if plan is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Program is paused or has no published revision",
        )
    return plan


@router.post(
    "/scan-plans/{plan_id}/execute",
    tags=["operations"],
    status_code=status.HTTP_202_ACCEPTED,
)
async def execute_scan_plan(
    plan_id: UUID,
    repository: APIRepositoryDep,
    actor: ActorHeader = None,
) -> ScanPlanExecution:
    job_id = await repository.execute_scan_plan(_actor(actor), plan_id)
    if job_id is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Scan plan expired, was already used, or its program revision changed",
        )
    return ScanPlanExecution(plan_id=plan_id, job_id=job_id)


@router.post("/jobs/{job_id}/cancel", tags=["operations"])
async def cancel_job(
    job_id: UUID,
    body: ReasonRequest,
    repository: APIRepositoryDep,
    actor: ActorHeader = None,
) -> JobActionResponse:
    if not await repository.cancel_job(actor=_actor(actor), job_id=job_id, reason=body.reason):
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Job cannot be cancelled in its current state",
        )
    return JobActionResponse(job_id=job_id)


@router.post("/jobs/{job_id}/retry", tags=["operations"], status_code=status.HTTP_202_ACCEPTED)
async def retry_job(
    job_id: UUID,
    body: ReasonRequest,
    repository: APIRepositoryDep,
    actor: ActorHeader = None,
) -> JobActionResponse:
    replacement = await repository.retry_job(actor=_actor(actor), job_id=job_id, reason=body.reason)
    if replacement is None:
        raise HTTPException(status.HTTP_409_CONFLICT, "Job cannot be retried in its current state")
    return JobActionResponse(job_id=job_id, replacement_job_id=replacement)


@router.post("/scope-imports/preview", tags=["programs"])
async def preview_scope_import(
    body: ScopePreviewRequest,
    settings: APISettingsDep,
) -> ScopePreview:
    try:
        return await asyncio.to_thread(preview_scope, body, settings.programs_dir)
    except (OSError, ValueError) as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from None


@router.post(
    "/scope-imports/publish",
    tags=["programs"],
    status_code=status.HTTP_202_ACCEPTED,
)
async def publish_scope_import(
    body: ScopePublishRequest,
    settings: APISettingsDep,
    repository: APIRepositoryDep,
    actor: ActorHeader = None,
) -> ScopePublishResponse:
    try:
        preview, filename = await asyncio.to_thread(
            queue_scope_publish,
            body,
            settings.programs_dir,
            settings.scope_inbox_dir,
        )
    except ValueError as exc:
        raise HTTPException(status.HTTP_422_UNPROCESSABLE_ENTITY, str(exc)) from None
    except (OSError, RuntimeError) as exc:
        raise HTTPException(status.HTTP_409_CONFLICT, str(exc)) from None
    await repository.record_action(
        actor=_actor(actor),
        action="scope.publish_queued",
        subject_type="program",
        subject_id=None,
        reason=body.reason,
        details={"program": preview.program, "config_sha256": preview.proposed_sha256},
    )
    return ScopePublishResponse(program=preview.program, filename=filename)


@router.post("/programs/{slug}/pause", tags=["programs"])
async def pause_program(
    slug: ProgramSlug,
    body: PauseRequest,
    repository: APIRepositoryDep,
    actor: ActorHeader = None,
) -> ProgramActionResponse:
    result = await repository.pause_program(_actor(actor), slug, body.reason)
    if result is None:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Program not found")
    return result


@router.post("/programs/{slug}/resume", tags=["programs"])
async def resume_program(
    slug: ProgramSlug,
    repository: APIRepositoryDep,
    actor: ActorHeader = None,
) -> ProgramActionResponse:
    state = await repository.program_control_state(slug)
    if not state.exists:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Program not found")
    if state.revision_id is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Program has no published configuration revision",
        )
    result = await repository.resume_program(_actor(actor), slug)
    if result is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Program configuration is not in a resumable state",
        )
    return result


@router.post(
    "/programs/{slug}/scan",
    tags=["programs"],
    status_code=status.HTTP_202_ACCEPTED,
)
async def queue_program_scan(
    slug: ProgramSlug,
    body: ScanRequest,
    repository: APIRepositoryDep,
) -> ScanQueuedResponse:
    state = await repository.program_control_state(slug)
    if not state.exists:
        raise HTTPException(status.HTTP_404_NOT_FOUND, "Program not found")
    if not state.enabled:
        raise HTTPException(status.HTTP_409_CONFLICT, "Program is paused")
    if state.revision_id is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Program has no published configuration revision",
        )
    job_id = await repository.enqueue_manual_scan(slug, body.reason)
    if job_id is None:
        raise HTTPException(
            status.HTTP_409_CONFLICT,
            "Program configuration changed while queuing the scan",
        )
    return ScanQueuedResponse(program=slug, job_id=job_id)
