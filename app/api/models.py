from __future__ import annotations

from datetime import datetime
from enum import StrEnum
from typing import Literal
from uuid import UUID

from pydantic import BaseModel, ConfigDict, Field

from recon_asm.config import ProgramConfig

type JsonValue = str | int | float | bool | None | list[JsonValue] | dict[str, JsonValue]
type JsonObject = dict[str, JsonValue]


class APIModel(BaseModel):
    model_config = ConfigDict(extra="forbid")


class AssetKind(StrEnum):
    HOSTNAME = "hostname"
    IP = "ip"


class Severity(StrEnum):
    UNKNOWN = "unknown"
    INFO = "info"
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"


class FindingStatus(StrEnum):
    CANDIDATE = "candidate"
    VALIDATING = "validating"
    VERIFIED = "verified"
    REJECTED = "rejected"
    STALE = "stale"
    RESOLVED = "resolved"


class EventState(StrEnum):
    NEW = "new"
    SCORED = "scored"
    SUPPRESSED = "suppressed"
    ALERT_PENDING = "alert_pending"
    ALERTED = "alerted"


class RunStatus(StrEnum):
    QUEUED = "queued"
    RUNNING = "running"
    SUCCEEDED = "succeeded"
    PARTIAL = "partial"
    FAILED = "failed"
    CANCELLED = "cancelled"


class JobState(StrEnum):
    QUEUED = "queued"
    LEASED = "leased"
    RUNNING = "running"
    RETRY_WAIT = "retry_wait"
    SUCCEEDED = "succeeded"
    NOOP = "noop"
    FAILED = "failed"
    DEAD = "dead"
    CANCELLED = "cancelled"
    BLOCKED_SCOPE = "blocked_scope"
    BLOCKED_POLICY = "blocked_policy"


class JobStage(StrEnum):
    PASSIVE_DISCOVERY = "passive_discovery"
    DNS_PROBE = "dns_probe"
    HTTP_PROBE = "http_probe"
    CRAWL = "crawl"
    SCREENSHOT = "screenshot"
    NUCLEI_SCAN = "nuclei_scan"
    VALIDATE_FINDING = "validate_finding"
    SCORE_CHANGE = "score_change"
    DELIVER_ALERT = "deliver_alert"
    MAINTENANCE = "maintenance"


class SubjectType(StrEnum):
    PROGRAM = "program"
    ASSET = "asset"
    WEB_ASSET = "web_asset"
    ENDPOINT = "endpoint"
    FINDING = "finding"


class TriageState(StrEnum):
    UNREVIEWED = "unreviewed"
    WATCHING = "watching"
    INVESTIGATING = "investigating"
    READY_TO_REPORT = "ready_to_report"
    REPORTED = "reported"
    DISMISSED = "dismissed"


class ScanPlanState(StrEnum):
    READY = "ready"
    EXECUTED = "executed"
    BLOCKED = "blocked"
    EXPIRED = "expired"


class HealthResponse(APIModel):
    status: Literal["ok", "ready", "not_ready"]


class SystemStatus(APIModel):
    version: str
    build_sha: str
    webhook_configured: bool
    nuclei_allowlist_templates: int = Field(ge=0)
    docs_enabled: bool
    program_config_editing: bool = True
    ai_configured: bool = False


class Overview(APIModel):
    programs_total: int = Field(ge=0)
    programs_enabled: int = Field(ge=0)
    assets_active: int = Field(ge=0)
    web_assets_active: int = Field(ge=0)
    findings_open: int = Field(ge=0)
    findings_verified_high: int = Field(ge=0)
    jobs_pending: int = Field(ge=0)
    runs_last_24h: int = Field(ge=0)
    events_last_24h: int = Field(ge=0)
    events_high_value_24h: int = Field(ge=0)
    budget_used_today: int = Field(ge=0)
    budget_limit_today: int = Field(ge=0)
    generated_at: datetime


class Program(APIModel):
    id: UUID
    slug: str
    name: str
    enabled: bool
    paused_reason: str | None
    revision: int | None
    config_sha256: str | None
    published_at: datetime | None
    last_job_at: datetime | None
    asset_count: int = Field(ge=0)
    open_finding_count: int = Field(ge=0)


class Asset(APIModel):
    id: UUID
    program_id: UUID
    program: str
    kind: AssetKind
    canonical_key: str
    hostname: str | None
    ip_address: str | None
    first_seen: datetime
    last_seen: datetime
    last_checked: datetime | None
    active: bool
    missing_count: int = Field(ge=0)
    wildcard: bool
    metadata: JsonObject


class WebAsset(APIModel):
    id: UUID
    program_id: UUID
    program: str
    hostname: str
    scheme: Literal["http", "https"]
    port: int = Field(ge=1, le=65535)
    canonical_origin: str
    first_seen: datetime
    last_seen: datetime
    last_checked: datetime | None
    active: bool
    status_code: int | None = Field(default=None, ge=100, le=599)
    title: str | None
    technologies: list[str]
    response_ms: int | None = Field(default=None, ge=0)
    endpoint_count: int = Field(ge=0)


class Endpoint(APIModel):
    id: UUID
    program_id: UUID
    program: str
    web_asset_id: UUID
    canonical_origin: str
    canonical_key: str
    path: str
    method: str
    parameter_names: list[str]
    content_type: str | None
    first_seen: datetime
    last_seen: datetime
    active: bool
    metadata: JsonObject


class Finding(APIModel):
    id: UUID
    program_id: UUID
    program: str
    subject_type: str
    subject_id: UUID
    detector: str
    rule_id: str
    severity: Severity
    confidence: float = Field(ge=0, le=1)
    status: FindingStatus
    first_seen: datetime
    last_seen: datetime
    title: str | None
    metadata: JsonObject


class Event(APIModel):
    id: UUID
    program_id: UUID
    program: str
    subject_type: str
    subject_id: UUID
    kind: str
    previous: JsonObject | None
    current: JsonObject
    observed_at: datetime
    score: int | None = Field(default=None, ge=0, le=100)
    score_components: JsonObject
    state: EventState
    suppressed_reason: str | None


class Run(APIModel):
    id: UUID
    program_id: UUID
    program: str
    kind: str
    status: RunStatus
    tool_name: str | None
    tool_version: str | None
    started_at: datetime | None
    finished_at: datetime | None
    stats: JsonObject
    error_summary: str | None
    created_at: datetime


class Job(APIModel):
    id: UUID
    program_id: UUID
    program: str
    stage: JobStage
    subject_type: str
    subject_id: UUID
    reason: str
    priority: int
    state: JobState
    not_before: datetime
    attempts: int = Field(ge=0)
    max_attempts: int = Field(gt=0)
    lease_owner: str | None
    lease_expires_at: datetime | None
    last_error: str | None
    cancel_requested_at: datetime | None = None
    cancel_reason: str | None = None
    attempt_metrics: JsonObject
    finished_at: datetime | None
    created_at: datetime
    updated_at: datetime


class PauseRequest(APIModel):
    reason: str = Field(default="paused from API", min_length=1, max_length=500)


class ScanRequest(APIModel):
    reason: str = Field(default="manual API scan", min_length=1, max_length=500)


class ProgramActionResponse(APIModel):
    program: str
    enabled: bool
    paused_reason: str | None


class ScanQueuedResponse(APIModel):
    program: str
    job_id: UUID
    state: Literal["queued"] = "queued"


class ReasonRequest(APIModel):
    reason: str = Field(min_length=3, max_length=1000)


class FindingUpdateRequest(APIModel):
    status: FindingStatus
    reason: str = Field(min_length=3, max_length=1000)


class AnnotationRequest(APIModel):
    triage_state: TriageState
    note: str = Field(default="", max_length=10_000)
    tags: list[str] = Field(default_factory=list, max_length=25)
    expected_version: int | None = Field(default=None, ge=1)
    reason: str = Field(min_length=3, max_length=1000)


class Annotation(APIModel):
    id: UUID
    subject_type: str
    subject_id: UUID
    triage_state: TriageState
    note: str
    tags: list[str]
    version: int = Field(ge=1)
    created_at: datetime
    updated_at: datetime


class ScanPlanRequest(APIModel):
    program: str = Field(pattern=r"^[a-z0-9][a-z0-9_-]{0,62}$")
    stage: JobStage
    subject_type: SubjectType
    subject_id: UUID
    reason: str = Field(min_length=3, max_length=1000)


class ScanPlan(APIModel):
    id: UUID
    program: str
    revision_id: UUID
    stage: JobStage
    subject_type: SubjectType
    subject_id: UUID
    estimated_units: int = Field(ge=0)
    reason: str
    requested_by: str
    policy_summary: JsonObject
    state: ScanPlanState
    expires_at: datetime
    executed_job_id: UUID | None
    created_at: datetime
    executed_at: datetime | None


class ScanPlanExecution(APIModel):
    plan_id: UUID
    job_id: UUID
    state: Literal["queued"] = "queued"


class JobActionResponse(APIModel):
    job_id: UUID
    accepted: bool = True
    replacement_job_id: UUID | None = None


class AuditAction(APIModel):
    id: UUID
    actor: str
    action: str
    subject_type: str
    subject_id: UUID | None
    reason: str
    outcome: str
    details: JsonObject
    created_at: datetime


class ScopePreviewRequest(APIModel):
    filename: str = Field(
        min_length=5,
        max_length=255,
        pattern=r"^[A-Za-z0-9][A-Za-z0-9._-]*\.[cC][sS][vV]$",
    )
    content_base64: str = Field(min_length=1, max_length=8_000_000)
    program: str | None = Field(default=None, pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")


class ScopePreview(APIModel):
    program: str
    program_name: str
    status: Literal["created", "updated", "unchanged"]
    current_sha256: str | None
    proposed_sha256: str
    domains: list[str]
    cidrs: list[str]
    added_domains: list[str]
    removed_domains: list[str]
    references: int = Field(ge=0)
    ignored: int = Field(ge=0)
    warnings: list[str]
    proposed_config: ProgramConfig


class ScopePublishRequest(ScopePreviewRequest):
    expected_current_sha256: str | None = Field(default=None, pattern=r"^[0-9a-f]{64}$")
    reason: str = Field(min_length=3, max_length=1000)


class ScopePublishResponse(APIModel):
    program: str
    state: Literal["queued"] = "queued"
    filename: str


class ProgramConfigResponse(APIModel):
    program: str
    revision: int
    config_sha256: str
    config: ProgramConfig


class ProgramConfigPreviewRequest(APIModel):
    config: ProgramConfig


class ProgramConfigPublishRequest(ProgramConfigPreviewRequest):
    expected_current_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")
    reason: str = Field(min_length=3, max_length=1000)


class ProgramConfigPreview(APIModel):
    program: str
    current_sha256: str
    proposed_sha256: str
    changed_sections: list[str]
    proposed_config: ProgramConfig


class ProgramConfigPublishResponse(APIModel):
    program: str
    state: Literal["queued"] = "queued"
    filename: str


class Page[ItemT: APIModel](APIModel):
    items: list[ItemT]
    page: int = Field(ge=1)
    page_size: int = Field(ge=1, le=200)
    total: int = Field(ge=0)
