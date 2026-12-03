from __future__ import annotations

from collections.abc import AsyncIterator, Sequence
from dataclasses import dataclass
from typing import Annotated, LiteralString, cast
from uuid import UUID

import psycopg
from fastapi import Depends, HTTPException, status
from psycopg import AsyncConnection
from psycopg.conninfo import make_conninfo
from psycopg.rows import dict_row
from psycopg.sql import SQL
from psycopg.types.json import Jsonb

from app.api.models import (
    Annotation,
    Asset,
    AssetKind,
    AuditAction,
    Endpoint,
    Event,
    EventState,
    Finding,
    FindingStatus,
    Job,
    JobStage,
    JobState,
    Overview,
    Page,
    Program,
    ProgramActionResponse,
    ProgramConfigResponse,
    Run,
    RunStatus,
    ScanPlan,
    Severity,
    TriageState,
    WebAsset,
)
from app.core.api_settings import APISettings
from app.core.auth import APISettingsDep

type Row = dict[str, object]


def _as_int(value: object) -> int:
    if isinstance(value, bool):
        return int(value)
    if isinstance(value, int):
        return value
    if isinstance(value, str):
        return int(value)
    raise TypeError(f"expected an integer-compatible database value, got {type(value).__name__}")


@dataclass(frozen=True, slots=True)
class ProgramControlState:
    exists: bool
    enabled: bool
    revision_id: UUID | None


def _conninfo(settings: APISettings) -> str:
    password = settings.require_database_password()
    return make_conninfo(
        host=settings.database_host,
        port=settings.database_port,
        dbname=settings.database_name,
        user=settings.database_user,
        password=password,
        connect_timeout=settings.connect_timeout_seconds,
        application_name="recon-asm-api",
    )


async def open_api_connection(
    settings: APISettings,
) -> AsyncConnection[Row]:
    return await AsyncConnection[Row].connect(
        _conninfo(settings),
        autocommit=True,
        row_factory=dict_row,
    )


class APIRepository:
    def __init__(self, connection: AsyncConnection[Row]) -> None:
        self._connection = connection

    async def ping(self) -> bool:
        cursor = await self._connection.execute("SELECT 1 AS ok")
        row = await cursor.fetchone()
        return row is not None and _as_int(row["ok"]) == 1

    async def _rows(
        self,
        query: str,
        params: Sequence[object] = (),
    ) -> list[Row]:
        cursor = await self._connection.execute(SQL(cast(LiteralString, query)), params)
        return list(await cursor.fetchall())

    async def _row(
        self,
        query: str,
        params: Sequence[object] = (),
    ) -> Row | None:
        cursor = await self._connection.execute(SQL(cast(LiteralString, query)), params)
        return await cursor.fetchone()

    async def _page_rows(
        self,
        select_sql: str,
        count_sql: str,
        params: Sequence[object],
        page: int,
        page_size: int,
    ) -> tuple[list[Row], int]:
        count_row = await self._row(count_sql, params)
        rows = await self._rows(
            f"{select_sql} LIMIT %s OFFSET %s",
            (*params, page_size, (page - 1) * page_size),
        )
        total = _as_int(count_row["total"]) if count_row is not None else 0
        return rows, total

    async def overview(self, program: str | None) -> Overview:
        row = await self._row(
            """
            WITH selected_programs AS (
              SELECT p.id
                FROM programs p
               WHERE %s::text IS NULL OR p.slug::text = %s::text
            )
            SELECT
              (SELECT count(*) FROM programs p
                WHERE p.id IN (SELECT id FROM selected_programs)) AS programs_total,
              (SELECT count(*) FROM programs p
                WHERE p.enabled AND p.id IN (SELECT id FROM selected_programs))
                AS programs_enabled,
              (SELECT count(*) FROM assets a
                WHERE a.active AND a.program_id IN (SELECT id FROM selected_programs))
                AS assets_active,
              (SELECT count(*) FROM web_assets w
                WHERE w.active AND w.program_id IN (SELECT id FROM selected_programs))
                AS web_assets_active,
              (SELECT count(*) FROM findings f
                WHERE f.status NOT IN ('rejected', 'stale', 'resolved')
                  AND f.program_id IN (SELECT id FROM selected_programs))
                AS findings_open,
              (SELECT count(*) FROM findings f
                WHERE f.status = 'verified' AND f.severity IN ('high', 'critical')
                  AND f.program_id IN (SELECT id FROM selected_programs))
                AS findings_verified_high,
              (SELECT count(*) FROM jobs j
                WHERE j.state IN ('queued', 'leased', 'running', 'retry_wait')
                  AND j.program_id IN (SELECT id FROM selected_programs))
                AS jobs_pending,
              (SELECT count(*) FROM runs r
                WHERE r.created_at >= now() - interval '24 hours'
                  AND r.program_id IN (SELECT id FROM selected_programs))
                AS runs_last_24h,
              (SELECT count(*) FROM change_events e
                WHERE e.observed_at >= now() - interval '24 hours'
                  AND e.program_id IN (SELECT id FROM selected_programs))
                AS events_last_24h,
              (SELECT count(*) FROM change_events e
                WHERE e.observed_at >= now() - interval '24 hours'
                  AND e.score >= 70
                  AND e.program_id IN (SELECT id FROM selected_programs))
                AS events_high_value_24h,
              COALESCE((SELECT sum(b.used_units) FROM request_budget_daily b
                WHERE b.budget_date = (now() AT TIME ZONE 'UTC')::date
                  AND b.program_id IN (SELECT id FROM selected_programs)), 0)
                AS budget_used_today,
              COALESCE((SELECT sum(b.limit_units) FROM request_budget_daily b
                WHERE b.budget_date = (now() AT TIME ZONE 'UTC')::date
                  AND b.program_id IN (SELECT id FROM selected_programs)), 0)
                AS budget_limit_today,
              now() AS generated_at
            """,
            (program, program),
        )
        if row is None:
            raise RuntimeError("overview query returned no row")
        return Overview.model_validate(row)

    async def list_programs(
        self,
        *,
        page: int,
        page_size: int,
        enabled: bool | None,
        query: str | None,
    ) -> Page[Program]:
        clauses: list[str] = []
        params: list[object] = []
        if enabled is not None:
            clauses.append("p.enabled = %s")
            params.append(enabled)
        if query is not None:
            clauses.append("(p.slug::text ILIKE %s OR p.name ILIKE %s)")
            term = f"%{query}%"
            params.extend((term, term))
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        select_sql = f"""
            SELECT p.id, p.slug::text AS slug, p.name, p.enabled,
                   p.paused_reason, r.revision, r.config_sha256, r.published_at,
                   (SELECT max(j.created_at) FROM jobs j
                     WHERE j.program_id = p.id) AS last_job_at,
                   (SELECT count(*) FROM assets a
                     WHERE a.program_id = p.id AND a.active) AS asset_count,
                   (SELECT count(*) FROM findings f
                     WHERE f.program_id = p.id
                       AND f.status NOT IN ('rejected', 'stale', 'resolved'))
                     AS open_finding_count
              FROM programs p
              LEFT JOIN program_revisions r ON r.id = p.current_revision_id
              {where}
             ORDER BY p.slug
        """
        rows, total = await self._page_rows(
            select_sql,
            f"SELECT count(*) AS total FROM programs p{where}",
            params,
            page,
            page_size,
        )
        return Page[Program](
            items=[Program.model_validate(row) for row in rows],
            page=page,
            page_size=page_size,
            total=total,
        )

    async def list_assets(
        self,
        *,
        page: int,
        page_size: int,
        program: str | None,
        kind: AssetKind | None,
        active: bool | None,
        query: str | None,
    ) -> Page[Asset]:
        clauses: list[str] = []
        params: list[object] = []
        if program is not None:
            clauses.append("p.slug::text = %s")
            params.append(program)
        if kind is not None:
            clauses.append("a.kind = %s")
            params.append(kind.value)
        if active is not None:
            clauses.append("a.active = %s")
            params.append(active)
        if query is not None:
            clauses.append(
                "(a.canonical_key ILIKE %s OR a.hostname::text ILIKE %s "
                "OR a.ip_address::text ILIKE %s)"
            )
            term = f"%{query}%"
            params.extend((term, term, term))
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        source = "FROM assets a JOIN programs p ON p.id = a.program_id"
        rows, total = await self._page_rows(
            f"""
            SELECT a.id, a.program_id, p.slug::text AS program,
                   a.kind::text AS kind, a.canonical_key,
                   a.hostname::text AS hostname, a.ip_address::text AS ip_address,
                   a.first_seen, a.last_seen, a.last_checked, a.active,
                   a.missing_count, a.wildcard, a.metadata
              {source} {where}
             ORDER BY a.last_seen DESC, a.id
            """,
            f"SELECT count(*) AS total {source} {where}",
            params,
            page,
            page_size,
        )
        return Page[Asset](
            items=[Asset.model_validate(row) for row in rows],
            page=page,
            page_size=page_size,
            total=total,
        )

    async def list_web_assets(
        self,
        *,
        page: int,
        page_size: int,
        program: str | None,
        active: bool | None,
        query: str | None,
    ) -> Page[WebAsset]:
        clauses: list[str] = []
        params: list[object] = []
        if program is not None:
            clauses.append("p.slug::text = %s")
            params.append(program)
        if active is not None:
            clauses.append("w.active = %s")
            params.append(active)
        if query is not None:
            clauses.append(
                "(w.canonical_origin ILIKE %s OR a.hostname::text ILIKE %s OR h.title ILIKE %s)"
            )
            term = f"%{query}%"
            params.extend((term, term, term))
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        source = """
            FROM web_assets w
            JOIN programs p ON p.id = w.program_id
            JOIN assets a ON a.id = w.hostname_asset_id
            LEFT JOIN http_observations h ON h.id = w.current_observation_id
        """
        rows, total = await self._page_rows(
            f"""
            SELECT w.id, w.program_id, p.slug::text AS program,
                   a.hostname::text AS hostname, w.scheme, w.port,
                   w.canonical_origin, w.first_seen, w.last_seen, w.last_checked,
                   w.active, h.status_code, h.title, h.technologies,
                   h.response_ms,
                   (SELECT count(*) FROM endpoints e
                     WHERE e.web_asset_id = w.id AND e.active) AS endpoint_count
              {source} {where}
             ORDER BY w.last_seen DESC, w.id
            """,
            f"SELECT count(*) AS total {source} {where}",
            params,
            page,
            page_size,
        )
        return Page[WebAsset](
            items=[WebAsset.model_validate(row) for row in rows],
            page=page,
            page_size=page_size,
            total=total,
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
        clauses: list[str] = []
        params: list[object] = []
        if program is not None:
            clauses.append("p.slug::text = %s")
            params.append(program)
        if web_asset_id is not None:
            clauses.append("e.web_asset_id = %s")
            params.append(web_asset_id)
        if active is not None:
            clauses.append("e.active = %s")
            params.append(active)
        if interesting is not None:
            expression = (
                "((e.method <> 'GET' OR cardinality(e.parameter_names) > 0 "
                "OR e.content_type ILIKE %s "
                "OR e.path ~* %s) AND NOT e.path ~* %s)"
            )
            clauses.append(expression if interesting else f"NOT {expression}")
            params.extend(
                (
                    "%json%",
                    (
                        "(^|/)(api|graphql|swagger|openapi|admin|auth|login|oauth|sso|"
                        "debug|internal|upload|webhook|callback|export|download|search|"
                        "users|account|config|secret|token|job)(/|$)"
                    ),
                    r"\.(js|css|png|jpe?g|gif|svg|webp|woff2?|ttf|ico|map)$",
                )
            )
        if query is not None:
            clauses.append(
                "(e.path ILIKE %s OR e.canonical_key ILIKE %s "
                "OR array_to_string(e.parameter_names, ' ') ILIKE %s)"
            )
            term = f"%{query}%"
            params.extend((term, term, term))
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        source = """
            FROM endpoints e
            JOIN programs p ON p.id = e.program_id
            JOIN web_assets w ON w.id = e.web_asset_id
        """
        rows, total = await self._page_rows(
            f"""
            SELECT e.id, e.program_id, p.slug::text AS program,
                   e.web_asset_id, w.canonical_origin, e.canonical_key,
                   e.path, e.method, e.parameter_names, e.content_type,
                   e.first_seen, e.last_seen, e.active, e.metadata
              {source} {where}
             ORDER BY CASE
                        WHEN e.path ~* '(graphql|swagger|openapi|admin|auth|debug|internal)'
                          THEN 0
                        WHEN cardinality(e.parameter_names) > 0 THEN 1
                        ELSE 2
                      END,
                      e.last_seen DESC, e.path, e.id
            """,
            f"SELECT count(*) AS total {source} {where}",
            params,
            page,
            page_size,
        )
        return Page[Endpoint](
            items=[Endpoint.model_validate(row) for row in rows],
            page=page,
            page_size=page_size,
            total=total,
        )

    async def list_findings(
        self,
        *,
        page: int,
        page_size: int,
        program: str | None,
        severity: Severity | None,
        finding_status: FindingStatus | None,
        minimum_confidence: float | None,
    ) -> Page[Finding]:
        clauses: list[str] = []
        params: list[object] = []
        if program is not None:
            clauses.append("p.slug::text = %s")
            params.append(program)
        if severity is not None:
            clauses.append("f.severity = %s")
            params.append(severity.value)
        if finding_status is not None:
            clauses.append("f.status = %s")
            params.append(finding_status.value)
        if minimum_confidence is not None:
            clauses.append("f.confidence >= %s")
            params.append(minimum_confidence)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        source = "FROM findings f JOIN programs p ON p.id = f.program_id"
        rows, total = await self._page_rows(
            f"""
            SELECT f.id, f.program_id, p.slug::text AS program,
                   f.subject_type::text AS subject_type, f.subject_id,
                   f.detector, f.rule_id, f.severity::text AS severity,
                   f.confidence::double precision AS confidence,
                   f.status::text AS status, f.first_seen, f.last_seen,
                   f.title, f.metadata
              {source} {where}
             ORDER BY CASE f.severity
                        WHEN 'critical' THEN 5 WHEN 'high' THEN 4
                        WHEN 'medium' THEN 3 WHEN 'low' THEN 2
                        WHEN 'info' THEN 1 ELSE 0 END DESC,
                      f.last_seen DESC, f.id
            """,
            f"SELECT count(*) AS total {source} {where}",
            params,
            page,
            page_size,
        )
        return Page[Finding](
            items=[Finding.model_validate(row) for row in rows],
            page=page,
            page_size=page_size,
            total=total,
        )

    async def list_events(
        self,
        *,
        page: int,
        page_size: int,
        program: str | None,
        event_state: EventState | None,
        minimum_score: int | None,
    ) -> Page[Event]:
        clauses: list[str] = []
        params: list[object] = []
        if program is not None:
            clauses.append("p.slug::text = %s")
            params.append(program)
        if event_state is not None:
            clauses.append("e.state = %s")
            params.append(event_state.value)
        if minimum_score is not None:
            clauses.append("e.score >= %s")
            params.append(minimum_score)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        source = "FROM change_events e JOIN programs p ON p.id = e.program_id"
        rows, total = await self._page_rows(
            f"""
            SELECT e.id, e.program_id, p.slug::text AS program,
                   e.subject_type::text AS subject_type, e.subject_id, e.kind,
                   e.previous, e.current, e.observed_at, e.score,
                   e.score_components, e.state::text AS state,
                   e.suppressed_reason
              {source} {where}
             ORDER BY e.observed_at DESC, e.id
            """,
            f"SELECT count(*) AS total {source} {where}",
            params,
            page,
            page_size,
        )
        return Page[Event](
            items=[Event.model_validate(row) for row in rows],
            page=page,
            page_size=page_size,
            total=total,
        )

    async def list_runs(
        self,
        *,
        page: int,
        page_size: int,
        program: str | None,
        run_status: RunStatus | None,
        kind: str | None,
    ) -> Page[Run]:
        clauses: list[str] = []
        params: list[object] = []
        if program is not None:
            clauses.append("p.slug::text = %s")
            params.append(program)
        if run_status is not None:
            clauses.append("r.status = %s")
            params.append(run_status.value)
        if kind is not None:
            clauses.append("r.kind = %s")
            params.append(kind)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        source = "FROM runs r JOIN programs p ON p.id = r.program_id"
        rows, total = await self._page_rows(
            f"""
            SELECT r.id, r.program_id, p.slug::text AS program,
                   r.kind, r.status::text AS status, r.tool_name,
                   r.tool_version, r.started_at, r.finished_at,
                   r.stats, r.error_summary, r.created_at
              {source} {where}
             ORDER BY r.created_at DESC, r.id
            """,
            f"SELECT count(*) AS total {source} {where}",
            params,
            page,
            page_size,
        )
        return Page[Run](
            items=[Run.model_validate(row) for row in rows],
            page=page,
            page_size=page_size,
            total=total,
        )

    async def list_jobs(
        self,
        *,
        page: int,
        page_size: int,
        program: str | None,
        job_state: JobState | None,
        stage: JobStage | None,
    ) -> Page[Job]:
        clauses: list[str] = []
        params: list[object] = []
        if program is not None:
            clauses.append("p.slug::text = %s")
            params.append(program)
        if job_state is not None:
            clauses.append("j.state = %s")
            params.append(job_state.value)
        if stage is not None:
            clauses.append("j.stage = %s")
            params.append(stage.value)
        where = f" WHERE {' AND '.join(clauses)}" if clauses else ""
        source = "FROM jobs j JOIN programs p ON p.id = j.program_id"
        rows, total = await self._page_rows(
            f"""
            SELECT j.id, j.program_id, p.slug::text AS program,
                   j.stage::text AS stage, j.subject_type::text AS subject_type,
                   j.subject_id, j.reason, j.priority, j.state::text AS state,
                   j.not_before, j.attempts, j.max_attempts, j.lease_owner,
                   j.lease_expires_at, j.last_error, j.cancel_requested_at,
                   j.cancel_reason, j.finished_at,
                   COALESCE((SELECT ja.metrics FROM job_attempts ja
                     WHERE ja.job_id = j.id
                     ORDER BY ja.attempt DESC LIMIT 1), '{{}}'::jsonb)
                     AS attempt_metrics,
                   j.created_at, j.updated_at
              {source} {where}
             ORDER BY j.created_at DESC, j.id
            """,
            f"SELECT count(*) AS total {source} {where}",
            params,
            page,
            page_size,
        )
        return Page[Job](
            items=[Job.model_validate(row) for row in rows],
            page=page,
            page_size=page_size,
            total=total,
        )

    async def pause_program(
        self,
        actor: str,
        slug: str,
        reason: str,
    ) -> ProgramActionResponse | None:
        row = await self._row(
            "SELECT asm_api_pause_program(%s, %s, %s) AS changed",
            (actor, slug, reason),
        )
        if row is None or not bool(row["changed"]):
            return None
        return await self._program_action(slug)

    async def resume_program(self, actor: str, slug: str) -> ProgramActionResponse | None:
        row = await self._row(
            "SELECT asm_api_resume_program(%s, %s) AS changed",
            (actor, slug),
        )
        if row is None or not bool(row["changed"]):
            return None
        return await self._program_action(slug)

    async def _program_action(self, slug: str) -> ProgramActionResponse | None:
        row = await self._row(
            """
            SELECT slug::text AS program, enabled, paused_reason
              FROM programs WHERE slug = %s
            """,
            (slug,),
        )
        return ProgramActionResponse.model_validate(row) if row is not None else None

    async def program_control_state(self, slug: str) -> ProgramControlState:
        row = await self._row(
            """
            SELECT enabled, current_revision_id
              FROM programs WHERE slug = %s
            """,
            (slug,),
        )
        if row is None:
            return ProgramControlState(False, False, None)
        revision = row["current_revision_id"]
        return ProgramControlState(
            True,
            bool(row["enabled"]),
            revision if isinstance(revision, UUID) else None,
        )

    async def enqueue_manual_scan(self, slug: str, reason: str) -> UUID | None:
        row = await self._row(
            "SELECT asm_api_enqueue_scan(%s, %s) AS job_id",
            (slug, reason),
        )
        if row is None:
            return None
        job_id = row["job_id"]
        return job_id if isinstance(job_id, UUID) else UUID(str(job_id))

    async def get_program_config(self, slug: str) -> ProgramConfigResponse | None:
        row = await self._row(
            """
            SELECT p.slug::text AS program, r.revision, r.config_sha256, r.config
              FROM programs p
              JOIN program_revisions r ON r.id = p.current_revision_id
             WHERE p.slug = %s AND r.state = 'published'
            """,
            (slug,),
        )
        return ProgramConfigResponse.model_validate(row) if row is not None else None

    async def create_scan_plan(
        self,
        *,
        actor: str,
        program: str,
        stage: str,
        subject_type: str,
        subject_id: UUID,
        reason: str,
    ) -> ScanPlan | None:
        row = await self._row(
            "SELECT asm_api_create_scan_plan(%s, %s, %s, %s, %s, %s) AS plan_id",
            (actor, program, stage, subject_type, subject_id, reason),
        )
        if row is None or row["plan_id"] is None:
            return None
        return await self.get_scan_plan(UUID(str(row["plan_id"])))

    async def get_scan_plan(self, plan_id: UUID) -> ScanPlan | None:
        row = await self._row(
            """
            SELECT sp.id, p.slug::text AS program, sp.revision_id,
                   sp.stage::text AS stage, sp.subject_type::text AS subject_type,
                   sp.subject_id, sp.estimated_units, sp.reason, sp.requested_by,
                   sp.policy_summary, sp.state::text AS state, sp.expires_at,
                   sp.executed_job_id, sp.created_at, sp.executed_at
              FROM scan_plans sp
              JOIN programs p ON p.id = sp.program_id
             WHERE sp.id = %s
            """,
            (plan_id,),
        )
        return ScanPlan.model_validate(row) if row is not None else None

    async def execute_scan_plan(self, actor: str, plan_id: UUID) -> UUID | None:
        row = await self._row(
            "SELECT asm_api_execute_scan_plan(%s, %s) AS job_id",
            (actor, plan_id),
        )
        if row is None or row["job_id"] is None:
            return None
        return UUID(str(row["job_id"]))

    async def update_finding_status(
        self,
        *,
        actor: str,
        finding_id: UUID,
        finding_status: FindingStatus,
        reason: str,
    ) -> bool:
        row = await self._row(
            "SELECT asm_api_update_finding(%s, %s, %s, %s) AS changed",
            (actor, finding_id, finding_status.value, reason),
        )
        return row is not None and bool(row["changed"])

    async def put_annotation(
        self,
        *,
        actor: str,
        subject_type: str,
        subject_id: UUID,
        triage_state: TriageState,
        note: str,
        tags: list[str],
        expected_version: int | None,
        reason: str,
    ) -> Annotation | None:
        row = await self._row(
            "SELECT asm_api_put_annotation(%s, %s, %s, %s, %s, %s, %s, %s) AS version",
            (
                actor,
                subject_type,
                subject_id,
                triage_state.value,
                note,
                tags,
                expected_version,
                reason,
            ),
        )
        if row is None or row["version"] is None:
            return None
        annotation = await self._row(
            """
            SELECT id, subject_type, subject_id, triage_state::text AS triage_state,
                   note, tags, version, created_at, updated_at
              FROM operator_annotations
             WHERE subject_type = %s AND subject_id = %s
            """,
            (subject_type, subject_id),
        )
        return Annotation.model_validate(annotation) if annotation is not None else None

    async def list_annotations(
        self,
        *,
        page: int,
        page_size: int,
        subject_type: str | None,
    ) -> Page[Annotation]:
        where = " WHERE subject_type = %s" if subject_type else ""
        params: list[object] = [subject_type] if subject_type else []
        rows, total = await self._page_rows(
            """
            SELECT id, subject_type, subject_id, triage_state::text AS triage_state,
                   note, tags, version, created_at, updated_at
              FROM operator_annotations
            """
            + where
            + " ORDER BY updated_at DESC, id",
            "SELECT count(*) AS total FROM operator_annotations" + where,
            params,
            page,
            page_size,
        )
        return Page[Annotation](
            items=[Annotation.model_validate(row) for row in rows],
            page=page,
            page_size=page_size,
            total=total,
        )

    async def list_audit_actions(
        self,
        *,
        page: int,
        page_size: int,
    ) -> Page[AuditAction]:
        rows, total = await self._page_rows(
            """
            SELECT id, actor, action, subject_type, subject_id, reason,
                   outcome, details, created_at
              FROM operator_actions
             ORDER BY created_at DESC, id
            """,
            "SELECT count(*) AS total FROM operator_actions",
            (),
            page,
            page_size,
        )
        return Page[AuditAction](
            items=[AuditAction.model_validate(row) for row in rows],
            page=page,
            page_size=page_size,
            total=total,
        )

    async def cancel_job(self, *, actor: str, job_id: UUID, reason: str) -> bool:
        row = await self._row(
            "SELECT asm_api_cancel_job(%s, %s, %s) AS changed",
            (actor, job_id, reason),
        )
        return row is not None and bool(row["changed"])

    async def retry_job(self, *, actor: str, job_id: UUID, reason: str) -> UUID | None:
        row = await self._row(
            "SELECT asm_api_retry_job(%s, %s, %s) AS job_id",
            (actor, job_id, reason),
        )
        if row is None or row["job_id"] is None:
            return None
        return UUID(str(row["job_id"]))

    async def record_action(
        self,
        *,
        actor: str,
        action: str,
        subject_type: str,
        subject_id: UUID | None,
        reason: str,
        outcome: str = "accepted",
        details: dict[str, object] | None = None,
    ) -> UUID:
        row = await self._row(
            "SELECT asm_api_record_action(%s, %s, %s, %s, %s, %s, %s) AS id",
            (actor, action, subject_type, subject_id, reason, outcome, Jsonb(details or {})),
        )
        if row is None:
            raise RuntimeError("audit action was not recorded")
        return UUID(str(row["id"]))


async def get_api_repository(
    settings: APISettingsDep,
) -> AsyncIterator[APIRepository]:
    try:
        connection = await open_api_connection(settings)
    except (psycopg.Error, RuntimeError) as exc:
        raise HTTPException(
            status_code=status.HTTP_503_SERVICE_UNAVAILABLE,
            detail="Database unavailable",
        ) from exc
    try:
        yield APIRepository(connection)
    finally:
        await connection.close()


APIRepositoryDep = Annotated[APIRepository, Depends(get_api_repository)]
