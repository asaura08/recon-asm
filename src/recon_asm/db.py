from __future__ import annotations

import hashlib
import json
from collections.abc import Iterator
from contextlib import contextmanager
from datetime import datetime
from ipaddress import ip_address
from typing import Any, Protocol
from uuid import UUID

from psycopg import Connection as PsycopgConnection
from psycopg.rows import dict_row
from psycopg.types.json import Jsonb

from .config import ProgramConfig
from .evidence import StoredEvidence
from .settings import Settings

type Connection = PsycopgConnection[dict[str, Any]]


class RowCountResult(Protocol):
    rowcount: int


class CommandExecutor(Protocol):
    def execute(
        self,
        query: str,
        params: tuple[Any, ...] | None = None,
    ) -> RowCountResult: ...


def _required_row(row: dict[str, Any] | None) -> dict[str, Any]:
    if row is None:
        raise RuntimeError("database statement returned no row")
    return row


TERMINAL_JOB_STATES = {
    "succeeded",
    "noop",
    "failed",
    "dead",
    "cancelled",
    "blocked_scope",
    "blocked_policy",
}


class LostJobLease(RuntimeError):
    """Raised when an attempt no longer owns a live job lease."""


def connect(settings: Settings) -> Connection:
    return PsycopgConnection[dict[str, Any]].connect(
        host=settings.database_host,
        port=settings.database_port,
        dbname=settings.database_name,
        user=settings.database_user,
        password=settings.database_password,
        row_factory=dict_row,
    )


@contextmanager
def transaction(settings: Settings) -> Iterator[Connection]:
    with connect(settings) as conn, conn.transaction():
        yield conn


def sync_program(conn: Connection, config: ProgramConfig) -> dict[str, Any]:
    paused_reason = None if config.enabled else "disabled_in_config"
    row = conn.execute(
        """
        INSERT INTO programs (slug, name, enabled, paused_reason)
        VALUES (%s, %s, %s, %s)
        ON CONFLICT (slug) DO UPDATE
           SET name = EXCLUDED.name,
               enabled = CASE
                 WHEN programs.paused_reason LIKE 'manual:%%'
                   OR programs.paused_reason = 'automatic_backoff_429_503'
                 THEN false ELSE EXCLUDED.enabled END,
               paused_reason = CASE
                 WHEN programs.paused_reason LIKE 'manual:%%'
                   OR programs.paused_reason = 'automatic_backoff_429_503'
                 THEN programs.paused_reason ELSE EXCLUDED.paused_reason END
        RETURNING id, current_revision_id
        """,
        (config.program, config.name, config.enabled, paused_reason),
    ).fetchone()
    assert row
    program_id = row["id"]
    current = None
    if row["current_revision_id"]:
        current = conn.execute(
            "SELECT id, config_sha256, revision FROM program_revisions WHERE id = %s",
            (row["current_revision_id"],),
        ).fetchone()
    if current and current["config_sha256"] == config.sha256():
        return {
            "program_id": program_id,
            "revision_id": current["id"],
            "revision": current["revision"],
            "changed": False,
        }

    revision = _required_row(
        conn.execute(
            """
            SELECT COALESCE(MAX(revision), 0) + 1 AS revision
              FROM program_revisions WHERE program_id = %s
            """,
            (program_id,),
        ).fetchone()
    )["revision"]
    new_revision = _required_row(
        conn.execute(
            """
            INSERT INTO program_revisions
              (program_id, revision, state, config, config_sha256, published_at)
            VALUES (%s, %s, 'published', %s, %s, now())
            RETURNING id
            """,
            (program_id, revision, Jsonb(config.model_dump(mode="json")), config.sha256()),
        ).fetchone()
    )["id"]
    conn.execute(
        "UPDATE programs SET current_revision_id = %s WHERE id = %s", (new_revision, program_id)
    )
    if current:
        conn.execute(
            "UPDATE program_revisions SET state = 'retired', retired_at = now() WHERE id = %s",
            (current["id"],),
        )

    capabilities = ["passive", "dns", "active_http", "crawl", "screenshot", "nuclei"]
    for rule in config.scope.domains:
        subject_type = "domain" if rule.startswith("*.") else "hostname"
        for capability in capabilities:
            conn.execute(
                """
                INSERT INTO scope_rules
                  (revision_id, effect, capability, subject_type, pattern, priority)
                VALUES (%s, 'allow', %s, %s, %s, 100)
                """,
                (new_revision, capability, subject_type, rule),
            )
    for rule in config.exclude:
        subject_type = "domain" if rule.startswith("*.") else "hostname"
        for capability in capabilities:
            conn.execute(
                """
                INSERT INTO scope_rules
                  (revision_id, effect, capability, subject_type, pattern, priority)
                VALUES (%s, 'deny', %s, %s, %s, 1000)
                """,
                (new_revision, capability, subject_type, rule),
            )
    for cidr in config.scope.cidrs:
        conn.execute(
            """
            INSERT INTO scope_rules
              (revision_id, effect, capability, subject_type, pattern, priority)
            VALUES (%s, 'allow', 'portscan', 'cidr', %s, 100)
            """,
            (new_revision, cidr),
        )
    return {
        "program_id": program_id,
        "revision_id": new_revision,
        "revision": revision,
        "changed": True,
    }


def list_program_rows(conn: Connection) -> list[dict[str, Any]]:
    return list(
        conn.execute(
            """
            SELECT p.id, p.slug::text, p.name, p.enabled, p.paused_reason,
                   r.revision, r.config_sha256, r.published_at,
                   (SELECT max(created_at) FROM jobs j WHERE j.program_id = p.id) AS last_job_at
            FROM programs p
            LEFT JOIN program_revisions r ON r.id = p.current_revision_id
            ORDER BY p.slug
            """
        ).fetchall()
    )


def enqueue_job(
    conn: Connection,
    *,
    program_id: UUID,
    revision_id: UUID,
    stage: str,
    subject_type: str,
    subject_id: UUID,
    reason: str,
    dedupe_key: str,
    payload: dict[str, Any] | None = None,
    priority: int = 100,
    not_before: datetime | None = None,
) -> UUID | None:
    row = conn.execute(
        """
        INSERT INTO jobs
          (program_id, revision_id, stage, subject_type, subject_id, reason,
           priority, dedupe_key, payload, not_before)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, COALESCE(%s, now()))
        ON CONFLICT (dedupe_key) DO NOTHING
        RETURNING id
        """,
        (
            program_id,
            revision_id,
            stage,
            subject_type,
            subject_id,
            reason,
            priority,
            dedupe_key,
            Jsonb(payload or {}),
            not_before,
        ),
    ).fetchone()
    return row["id"] if row else None


def reserve_request_budget(
    conn: Connection,
    *,
    program_id: UUID,
    job_id: UUID,
    stage: str,
    category: str,
    requested_subjects: int,
    unit_cost: int,
    daily_limit: int,
) -> dict[str, int]:
    """Atomically reserve conservative traffic units for one job attempt.

    A category must include the attempt number. Re-reading the same reservation
    is idempotent, while a retry gets a fresh reservation and cannot silently
    exceed the program's UTC-day limit.
    """
    if requested_subjects < 1 or unit_cost < 1 or daily_limit < 1:
        return {"subjects": 0, "units": 0, "remaining": max(0, daily_limit)}
    lock_key = f"{job_id}:{category}"
    conn.execute("SELECT pg_advisory_xact_lock(hashtext(%s))", (lock_key,))
    existing = conn.execute(
        """
        SELECT subjects, units
          FROM request_budget_ledger
         WHERE job_id = %s AND category = %s
        """,
        (job_id, category),
    ).fetchone()
    if existing:
        used = conn.execute(
            """
            SELECT used_units FROM request_budget_daily
             WHERE program_id = %s AND budget_date = (now() AT TIME ZONE 'UTC')::date
            """,
            (program_id,),
        ).fetchone()
        return {
            "subjects": int(existing["subjects"]),
            "units": int(existing["units"]),
            "remaining": max(0, daily_limit - int(used["used_units"] if used else 0)),
        }

    row = conn.execute(
        """
        INSERT INTO request_budget_daily
          (program_id, budget_date, limit_units, used_units)
        VALUES (%s, (now() AT TIME ZONE 'UTC')::date, %s, 0)
        ON CONFLICT (program_id, budget_date) DO UPDATE
          SET limit_units = GREATEST(request_budget_daily.used_units, EXCLUDED.limit_units),
              updated_at = now()
        RETURNING budget_date, used_units
        """,
        (program_id, daily_limit),
    ).fetchone()
    row = _required_row(row)
    available = max(0, daily_limit - int(row["used_units"]))
    subjects = min(requested_subjects, available // unit_cost)
    if subjects < 1:
        return {"subjects": 0, "units": 0, "remaining": available}
    units = subjects * unit_cost
    conn.execute(
        """
        UPDATE request_budget_daily
           SET used_units = used_units + %s, updated_at = now()
         WHERE program_id = %s AND budget_date = %s
        """,
        (units, program_id, row["budget_date"]),
    )
    conn.execute(
        """
        INSERT INTO request_budget_ledger
          (program_id, job_id, budget_date, stage, category, units, subjects, unit_cost)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s)
        """,
        (program_id, job_id, row["budget_date"], stage, category, units, subjects, unit_cost),
    )
    return {"subjects": subjects, "units": units, "remaining": available - units}


def claim_job(conn: Connection, worker_id: str, lease_minutes: int = 10) -> dict[str, Any] | None:
    row = conn.execute(
        "SELECT * FROM asm_claim_jobs(%s, 1, make_interval(mins => %s))",
        (worker_id, lease_minutes),
    ).fetchone()
    if not row:
        return None
    claimed = conn.execute(
        """
        UPDATE jobs
           SET state = 'running'
         WHERE id = %s AND state = 'leased' AND lease_owner = %s
           AND attempts = %s AND lease_expires_at > now()
        """,
        (row["id"], worker_id, row["attempts"]),
    )
    if claimed.rowcount != 1:
        raise LostJobLease(f"job {row['id']} lease was lost before execution")
    attempt = _required_row(
        conn.execute(
            """
            INSERT INTO job_attempts (job_id, attempt, worker_id)
            VALUES (%s, %s, %s)
            RETURNING id
            """,
            (row["id"], row["attempts"], worker_id),
        ).fetchone()
    )["id"]
    row["attempt_id"] = attempt
    row["state"] = "running"
    context = conn.execute(
        """
        SELECT p.slug::text AS program_slug, r.config_sha256
        FROM programs p JOIN program_revisions r ON r.id = %s
        WHERE p.id = %s
        """,
        (row["revision_id"], row["program_id"]),
    ).fetchone()
    if not context:
        raise RuntimeError(f"job {row['id']} references missing program context")
    row.update(context)
    return row


def renew_job_lease(
    conn: Connection | CommandExecutor,
    job_id: UUID,
    worker_id: str,
    lease_minutes: int = 10,
) -> bool:
    result = conn.execute(
        """
        UPDATE jobs j
           SET lease_expires_at = now() + make_interval(mins => %s)
          FROM programs p
         WHERE j.id = %s AND j.state = 'running' AND j.lease_owner = %s
           AND j.lease_expires_at > now() AND p.id = j.program_id AND p.enabled
           AND j.cancel_requested_at IS NULL
        """,
        (lease_minutes, job_id, worker_id),
    )
    return result.rowcount == 1


def finish_job(
    conn: Connection | CommandExecutor,
    job: dict[str, Any],
    state: str,
    *,
    error: str | None = None,
    metrics: dict[str, Any] | None = None,
) -> None:
    if state not in TERMINAL_JOB_STATES and state != "retry_wait":
        raise ValueError(f"invalid final job state: {state}")
    lease_owner = str(job.get("lease_owner") or "").strip()
    if not lease_owner:
        raise LostJobLease(f"job {job['id']} has no lease owner")
    if state == "retry_wait":
        delay = min(60, 2 ** int(job["attempts"]))
        updated = conn.execute(
            """
            UPDATE jobs
               SET state = 'retry_wait', last_error = %s,
                   not_before = now() + make_interval(mins => %s)
             WHERE id = %s AND state = 'running' AND lease_owner = %s
               AND attempts = %s AND lease_expires_at > now()
            """,
            (error, delay, job["id"], lease_owner, job["attempts"]),
        )
        outcome = "failed"
    else:
        updated = conn.execute(
            """
            UPDATE jobs SET state = %s, last_error = %s
             WHERE id = %s AND state = 'running' AND lease_owner = %s
               AND attempts = %s AND lease_expires_at > now()
            """,
            (state, error, job["id"], lease_owner, job["attempts"]),
        )
        outcome = "succeeded" if state in {"succeeded", "noop"} else "failed"
    if updated.rowcount != 1:
        raise LostJobLease(f"job {job['id']} no longer owns a live lease")
    attempt = conn.execute(
        """
        UPDATE job_attempts
           SET outcome = %s, finished_at = now(), error_class = %s, metrics = %s
         WHERE id = %s AND outcome = 'running' AND worker_id = %s
        """,
        (
            outcome,
            error[:200] if error else None,
            Jsonb(metrics or {}),
            job["attempt_id"],
            lease_owner,
        ),
    )
    if attempt.rowcount != 1:
        raise LostJobLease(f"job {job['id']} attempt is no longer active")


def defer_job_for_budget(
    conn: Connection,
    job: dict[str, Any],
    *,
    not_before: datetime,
    reason: str,
) -> None:
    """Move a claimed job to the next budget window without spending a retry."""
    lease_owner = str(job.get("lease_owner") or "").strip()
    if not lease_owner:
        raise LostJobLease(f"job {job['id']} has no lease owner")
    updated = conn.execute(
        """
        UPDATE jobs
           SET state = 'retry_wait', last_error = %s, not_before = %s,
               max_attempts = max_attempts + 1,
               payload = jsonb_set(
                 payload,
                 '{budget_deferrals}',
                 to_jsonb(COALESCE((payload->>'budget_deferrals')::integer, 0) + 1),
                 true
               )
         WHERE id = %s AND state = 'running' AND lease_owner = %s
           AND attempts = %s AND lease_expires_at > now()
        """,
        (reason[:1000], not_before, job["id"], lease_owner, job["attempts"]),
    )
    if updated.rowcount != 1:
        raise LostJobLease(f"job {job['id']} no longer owns a live lease")
    attempt = conn.execute(
        """
        UPDATE job_attempts
           SET outcome = 'cancelled', finished_at = now(), error_class = 'budget_deferred',
               metrics = %s
         WHERE id = %s AND outcome = 'running' AND worker_id = %s
        """,
        (
            Jsonb({"not_before": not_before.isoformat(), "reason": reason}),
            job["attempt_id"],
            lease_owner,
        ),
    )
    if attempt.rowcount != 1:
        raise LostJobLease(f"job {job['id']} attempt is no longer active")


def start_run(conn: Connection, job: dict[str, Any], kind: str, tools: dict[str, str]) -> UUID:
    return _required_row(
        conn.execute(
            """
            INSERT INTO runs
              (program_id, revision_id, kind, status, tool_name, tool_version,
               tool_arguments, started_at)
            VALUES (%s, %s, %s, 'running', 'recon-asm', %s, %s, now())
            RETURNING id
            """,
            (
                job["program_id"],
                job["revision_id"],
                kind,
                tools.get("recon-asm", "unknown"),
                Jsonb([tools]),
            ),
        ).fetchone()
    )["id"]


def finish_run(
    conn: Connection,
    run_id: UUID,
    status: str,
    stats: dict[str, Any],
    error: str | None = None,
) -> None:
    conn.execute(
        """
        UPDATE runs SET status = %s, stats = %s, error_summary = %s, finished_at = now()
        WHERE id = %s
        """,
        (status, Jsonb(stats), error, run_id),
    )


def register_evidence(conn: Connection, evidence: StoredEvidence, expires_days: int = 30) -> UUID:
    row = conn.execute(
        """
        INSERT INTO evidence_objects
          (sha256, storage_key, content_type, content_encoding, size_bytes, expires_at)
        VALUES (%s, %s, %s, 'gzip', %s, now() + make_interval(days => %s))
        ON CONFLICT (sha256) DO UPDATE
          SET expires_at = GREATEST(evidence_objects.expires_at, EXCLUDED.expires_at)
        RETURNING id
        """,
        (evidence.sha256, str(evidence.path), evidence.content_type, evidence.size, expires_days),
    ).fetchone()
    row = _required_row(row)
    return row["id"]


def create_discovery(
    conn: Connection,
    *,
    program_id: UUID,
    run_id: UUID,
    source: str,
    raw_value: str,
    normalized_value: str,
    allowed: bool,
    rejection_reason: str | None,
) -> tuple[UUID | None, bool]:
    asset_id = None
    is_new = False
    if allowed:
        row = conn.execute(
            """
            INSERT INTO assets
              (program_id, kind, canonical_key, hostname, first_seen, last_seen)
            VALUES (%s, 'hostname', %s, %s, now(), now())
            ON CONFLICT (program_id, kind, canonical_key) DO UPDATE
              SET last_seen = now(), active = true
            RETURNING id, (xmax = 0) AS inserted
            """,
            (program_id, normalized_value, normalized_value),
        ).fetchone()
        row = _required_row(row)
        asset_id, is_new = row["id"], bool(row["inserted"])
    row_hash = hashlib.sha256(f"{source}\0{raw_value}\0{normalized_value}".encode()).hexdigest()
    conn.execute(
        """
        INSERT INTO discoveries
          (program_id, run_id, asset_id, source, raw_value, normalized_value,
           scope_decision, rejection_reason, row_hash)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (run_id, row_hash) DO NOTHING
        """,
        (
            program_id,
            run_id,
            asset_id,
            source,
            raw_value,
            normalized_value,
            "allow" if allowed else "deny",
            rejection_reason,
            row_hash,
        ),
    )
    return asset_id, is_new


def due_hostnames(
    conn: Connection, program_id: UUID, refresh_minutes: int, limit: int = 5000
) -> list[dict[str, Any]]:
    return list(
        conn.execute(
            """
            SELECT id, hostname::text AS hostname, last_checked
            FROM assets
            WHERE program_id = %s AND kind = 'hostname' AND active
              AND (last_checked IS NULL OR last_checked < now() - make_interval(mins => %s))
            ORDER BY last_checked NULLS FIRST, first_seen
            LIMIT %s
            """,
            (program_id, refresh_minutes, limit),
        ).fetchall()
    )


def record_dns(
    conn: Connection,
    *,
    program_id: UUID,
    run_id: UUID,
    asset_id: UUID,
    rrsets: dict[str, Any],
    successful: bool,
    rcode: str | None,
    evidence_id: UUID | None,
) -> None:
    fingerprint = hashlib.sha256(
        json.dumps(rrsets, sort_keys=True, separators=(",", ":")).encode()
    ).hexdigest()
    conn.execute(
        """
        INSERT INTO dns_observations
          (program_id, run_id, asset_id, successful, rcode, rrsets,
           fingerprint, raw_evidence_id, error_class)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (run_id, asset_id) DO NOTHING
        """,
        (
            program_id,
            run_id,
            asset_id,
            successful,
            rcode if successful else None,
            Jsonb(rrsets),
            fingerprint,
            evidence_id,
            None if successful else "unresolved",
        ),
    )
    if successful:
        conn.execute(
            """
            UPDATE assets
               SET last_checked = now(), missing_count = 0, active = true
             WHERE id = %s
            """,
            (asset_id,),
        )
        raw_addresses = [*rrsets.get("a", []), *rrsets.get("aaaa", [])]
        for raw_address in sorted(set(raw_addresses)):
            try:
                address = str(ip_address(raw_address))
            except ValueError:
                continue
            ip_row = conn.execute(
                """
                INSERT INTO assets
                  (program_id, kind, canonical_key, ip_address, first_seen, last_seen)
                VALUES (%s, 'ip', %s, %s, now(), now())
                ON CONFLICT (program_id, kind, canonical_key) DO UPDATE
                  SET last_seen = now(), active = true, missing_count = 0
                RETURNING id
                """,
                (program_id, address, address),
            ).fetchone()
            assert ip_row is not None
            conn.execute(
                """
                INSERT INTO asset_edges
                  (program_id, from_asset_id, to_asset_id, relation, first_seen, last_seen)
                VALUES (%s, %s, %s, 'resolves_to', now(), now())
                ON CONFLICT (program_id, from_asset_id, to_asset_id, relation)
                  DO UPDATE SET last_seen = now()
                """,
                (program_id, asset_id, ip_row["id"]),
            )
    else:
        conn.execute(
            """
            UPDATE assets
               SET last_checked = now(),
                   missing_count = missing_count + 1,
                   active = CASE WHEN missing_count + 1 >= 3 THEN false ELSE active END
             WHERE id = %s
            """,
            (asset_id,),
        )


def mark_web_assets_missing(
    conn: Connection,
    hostname_asset_ids: list[UUID],
) -> None:
    """Age web origins only after their hostname returned no HTTP observation."""
    if not hostname_asset_ids:
        return
    conn.execute(
        """
        UPDATE web_assets
           SET last_checked = now(),
               missing_count = missing_count + 1,
               active = CASE WHEN missing_count + 1 >= 3 THEN false ELSE active END
         WHERE hostname_asset_id = ANY(%s)
        """,
        (hostname_asset_ids,),
    )


def upsert_web_observation(
    conn: Connection,
    *,
    program_id: UUID,
    run_id: UUID,
    hostname_asset_id: UUID,
    origin: str,
    scheme: str,
    port: int,
    observation: dict[str, Any],
    evidence_id: UUID | None,
) -> dict[str, Any]:
    web = conn.execute(
        """
        INSERT INTO web_assets
          (program_id, hostname_asset_id, scheme, port, canonical_origin,
           first_seen, last_seen, last_checked)
        VALUES (%s, %s, %s, %s, %s, now(), now(), now())
        ON CONFLICT (program_id, canonical_origin) DO UPDATE
          SET last_seen = now(), last_checked = now(), active = true, missing_count = 0
        RETURNING id, current_observation_id, (xmax = 0) AS inserted
        """,
        (program_id, hostname_asset_id, scheme, port, origin),
    ).fetchone()
    web = _required_row(web)
    previous = None
    if web["current_observation_id"]:
        previous = conn.execute(
            """
            SELECT status_code, title, technologies, selected_headers, redirect_location,
                   favicon_hash, body_hash, body_length, response_ms, material_fingerprint
            FROM http_observations WHERE id = %s
            """,
            (web["current_observation_id"],),
        ).fetchone()
    row = conn.execute(
        """
        INSERT INTO http_observations
          (program_id, run_id, web_asset_id, successful, status_code, title,
           technologies, selected_headers, redirect_location, favicon_hash,
           body_hash, body_length, response_ms, material_fingerprint, raw_evidence_id)
        VALUES (%s, %s, %s, true, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        RETURNING id
        """,
        (
            program_id,
            run_id,
            web["id"],
            observation.get("status_code"),
            observation.get("title"),
            Jsonb(observation.get("technologies", [])),
            Jsonb(observation.get("headers", {})),
            observation.get("redirect_location"),
            observation.get("favicon_hash"),
            observation.get("body_hash"),
            observation.get("body_length"),
            observation.get("response_ms"),
            observation["material_fingerprint"],
            evidence_id,
        ),
    ).fetchone()
    row = _required_row(row)
    conn.execute(
        "UPDATE web_assets SET current_observation_id = %s WHERE id = %s", (row["id"], web["id"])
    )
    return {
        "web_asset_id": web["id"],
        "is_new": bool(web["inserted"]),
        "previous": dict(previous) if previous else None,
        "current": observation,
        "changed": bool(
            previous and previous["material_fingerprint"] != observation["material_fingerprint"]
        ),
    }


def create_change_event(
    conn: Connection,
    *,
    program_id: UUID,
    subject_type: str,
    subject_id: UUID,
    kind: str,
    previous: dict[str, Any] | None,
    current: dict[str, Any],
    score: int,
    components: dict[str, int],
) -> UUID | None:
    old_fp = (previous or {}).get("material_fingerprint", "none")
    new_fp = current.get("material_fingerprint", "none")
    event_key = hashlib.sha256(f"{subject_id}|{kind}|{old_fp}|{new_fp}".encode()).hexdigest()
    state = "alert_pending" if score >= 70 else "scored"
    row = conn.execute(
        """
        INSERT INTO change_events
          (program_id, subject_type, subject_id, kind, event_key, previous,
           current, score, score_components, state)
        VALUES (%s, %s, %s, %s, %s, %s, %s, %s, %s, %s)
        ON CONFLICT (program_id, event_key) DO NOTHING
        RETURNING id
        """,
        (
            program_id,
            subject_type,
            subject_id,
            kind,
            event_key,
            Jsonb(previous) if previous else None,
            Jsonb(current),
            score,
            Jsonb(components),
            state,
        ),
    ).fetchone()
    if row and score >= 70:
        conn.execute(
            """
            INSERT INTO alert_outbox
              (program_id, change_event_id, channel, grouping_key, dedupe_key, payload)
            VALUES (%s, %s, 'webhook', %s, %s, %s)
            ON CONFLICT (dedupe_key) DO NOTHING
            """,
            (
                program_id,
                row["id"],
                f"{kind}:{new_fp}",
                event_key,
                Jsonb(
                    {"event_id": str(row["id"]), "kind": kind, "score": score, "current": current}
                ),
            ),
        )
    return row["id"] if row else None


def get_web_asset(conn: Connection, program_id: UUID, web_asset_id: UUID) -> dict[str, Any] | None:
    return conn.execute(
        """
        SELECT w.*, a.hostname::text AS hostname,
               o.status_code, o.title, o.technologies, o.selected_headers,
               o.redirect_location, o.favicon_hash, o.body_hash, o.body_length,
               o.response_ms, o.material_fingerprint
        FROM web_assets w
        JOIN assets a ON a.id = w.hostname_asset_id AND a.program_id = w.program_id
        LEFT JOIN http_observations o ON o.id = w.current_observation_id
        WHERE w.program_id = %s AND w.id = %s
        """,
        (program_id, web_asset_id),
    ).fetchone()


def get_finding_context(
    conn: Connection, program_id: UUID, finding_id: UUID
) -> dict[str, Any] | None:
    return conn.execute(
        """
        SELECT f.*, w.canonical_origin, a.hostname::text AS hostname,
               o.technologies, o.title, o.status_code
        FROM findings f
        JOIN web_assets w
          ON w.program_id = f.program_id AND w.id = f.subject_id
         AND f.subject_type = 'web_asset'
        JOIN assets a
          ON a.program_id = w.program_id AND a.id = w.hostname_asset_id
        LEFT JOIN http_observations o ON o.id = w.current_observation_id
        WHERE f.program_id = %s AND f.id = %s
        """,
        (program_id, finding_id),
    ).fetchone()


def upsert_endpoint(
    conn: Connection,
    *,
    program_id: UUID,
    web_asset_id: UUID,
    canonical_key: str,
    path: str,
    method: str,
    parameter_names: list[str],
    metadata: dict[str, Any] | None = None,
) -> tuple[UUID, bool]:
    row = conn.execute(
        """
        INSERT INTO endpoints
          (program_id, web_asset_id, canonical_key, path, method, parameter_names,
           first_seen, last_seen, metadata)
        VALUES (%s, %s, %s, %s, %s, %s, now(), now(), %s)
        ON CONFLICT (program_id, canonical_key) DO UPDATE
          SET last_seen = now(), active = true, metadata = endpoints.metadata || EXCLUDED.metadata
        RETURNING id, (xmax = 0) AS inserted
        """,
        (
            program_id,
            web_asset_id,
            canonical_key,
            path,
            method,
            parameter_names,
            Jsonb(metadata or {}),
        ),
    ).fetchone()
    row = _required_row(row)
    return row["id"], bool(row["inserted"])


def upsert_finding(
    conn: Connection,
    *,
    program_id: UUID,
    web_asset_id: UUID,
    run_id: UUID,
    detector: str,
    rule_id: str,
    severity: str,
    title: str,
    matched_at: str,
    evidence_hash: str,
    evidence_id: UUID | None,
    metadata: dict[str, Any],
) -> tuple[UUID, bool]:
    finding_key = hashlib.sha256(f"{detector}|{rule_id}|{matched_at}".encode()).hexdigest()
    row = conn.execute(
        """
        INSERT INTO findings
          (program_id, subject_type, subject_id, detector, rule_id, finding_key,
           severity, confidence, status, first_seen, last_seen,
           current_evidence_hash, title, metadata)
        VALUES (%s, 'web_asset', %s, %s, %s, %s, %s, 0.500, 'candidate',
                now(), now(), %s, %s, %s)
        ON CONFLICT (program_id, finding_key) DO UPDATE
          SET last_seen = now(), current_evidence_hash = EXCLUDED.current_evidence_hash,
              severity = EXCLUDED.severity, metadata = EXCLUDED.metadata
        RETURNING id, (xmax = 0) AS inserted
        """,
        (
            program_id,
            web_asset_id,
            detector,
            rule_id,
            finding_key,
            severity,
            evidence_hash,
            title,
            Jsonb(metadata),
        ),
    ).fetchone()
    row = _required_row(row)
    occurrence_key = hashlib.sha256(f"{run_id}|{finding_key}|{evidence_hash}".encode()).hexdigest()
    conn.execute(
        """
        INSERT INTO finding_occurrences
          (program_id, finding_id, run_id, occurrence_key, evidence_hash,
           evidence_id, reproducible, metadata)
        VALUES (%s, %s, %s, %s, %s, %s, false, %s)
        ON CONFLICT (finding_id, occurrence_key) DO NOTHING
        """,
        (
            program_id,
            row["id"],
            run_id,
            occurrence_key,
            evidence_hash,
            evidence_id,
            Jsonb(metadata),
        ),
    )
    return row["id"], bool(row["inserted"])


def attach_run_evidence(conn: Connection, run_id: UUID, evidence_id: UUID) -> None:
    conn.execute("UPDATE runs SET raw_evidence_id = %s WHERE id = %s", (evidence_id, run_id))


def queue_depth(conn: Connection) -> int:
    return _required_row(
        conn.execute(
            "SELECT count(*) AS n FROM jobs "
            "WHERE state IN ('queued','retry_wait','leased','running')"
        ).fetchone()
    )["n"]


def recent_events(conn: Connection, limit: int = 50) -> list[dict[str, Any]]:
    return list(
        conn.execute(
            """
            SELECT e.id, p.slug::text AS program, e.kind, e.score, e.state,
                   e.current, e.score_components, e.observed_at
            FROM change_events e JOIN programs p ON p.id = e.program_id
            ORDER BY e.observed_at DESC LIMIT %s
            """,
            (limit,),
        ).fetchall()
    )


def status_counts(conn: Connection) -> dict[str, Any]:
    return {
        "programs": _required_row(conn.execute("SELECT count(*) AS n FROM programs").fetchone())[
            "n"
        ],
        "enabled_programs": _required_row(
            conn.execute("SELECT count(*) AS n FROM programs WHERE enabled").fetchone()
        )["n"],
        "hostnames": _required_row(
            conn.execute("SELECT count(*) AS n FROM assets WHERE kind = 'hostname'").fetchone()
        )["n"],
        "web_assets": _required_row(
            conn.execute("SELECT count(*) AS n FROM web_assets").fetchone()
        )["n"],
        "endpoints": _required_row(conn.execute("SELECT count(*) AS n FROM endpoints").fetchone())[
            "n"
        ],
        "findings": _required_row(conn.execute("SELECT count(*) AS n FROM findings").fetchone())[
            "n"
        ],
        "queued_jobs": _required_row(
            conn.execute(
                """
                SELECT count(*) AS n FROM jobs
                 WHERE state IN ('queued','retry_wait','leased','running')
                """
            ).fetchone()
        )["n"],
        "pending_alerts": _required_row(
            conn.execute(
                """
                SELECT count(*) AS n FROM alert_outbox
                 WHERE state IN ('queued','retry_wait','delivering')
                """
            ).fetchone()
        )["n"],
    }


def claim_alert(conn: Connection, worker_id: str) -> dict[str, Any] | None:
    return conn.execute(
        """
        WITH candidate AS (
          SELECT id FROM alert_outbox
          WHERE state IN ('queued','retry_wait') AND not_before <= now()
            AND attempts < max_attempts
          ORDER BY not_before, created_at
          FOR UPDATE SKIP LOCKED LIMIT 1
        )
        UPDATE alert_outbox a
           SET state = 'delivering', attempts = attempts + 1,
               lease_owner = %s, lease_expires_at = now() + interval '2 minutes'
          FROM candidate c WHERE a.id = c.id
        RETURNING a.*
        """,
        (worker_id,),
    ).fetchone()


def finish_alert(
    conn: Connection, alert: dict[str, Any], delivered: bool, error: str | None = None
) -> None:
    if delivered:
        conn.execute(
            """
            UPDATE alert_outbox SET state = 'delivered', delivered_at = now(),
              lease_owner = NULL, lease_expires_at = NULL, last_error = NULL
            WHERE id = %s
            """,
            (alert["id"],),
        )
        conn.execute(
            "UPDATE change_events SET state = 'alerted' WHERE id = %s AND state = 'alert_pending'",
            (alert["change_event_id"],),
        )
        return
    terminal = int(alert["attempts"]) >= int(alert["max_attempts"])
    state = "dead" if terminal else "retry_wait"
    delay = min(240, 2 ** int(alert["attempts"]))
    conn.execute(
        """
        UPDATE alert_outbox SET state = %s, last_error = %s,
          not_before = now() + make_interval(mins => %s),
          lease_owner = NULL, lease_expires_at = NULL
        WHERE id = %s
        """,
        (state, (error or "delivery failed")[:1000], delay, alert["id"]),
    )


def reap_expired_work(conn: Connection) -> dict[str, int]:
    """Recover work whose owning process disappeared after taking a lease."""
    expired_jobs = list(
        conn.execute(
            """
            SELECT id, state, attempts, max_attempts
            FROM jobs
            WHERE state IN ('leased', 'running') AND lease_expires_at < now()
            FOR UPDATE
            """
        ).fetchall()
    )
    for row in expired_jobs:
        conn.execute(
            """
            UPDATE job_attempts
               SET outcome = 'failed', finished_at = now(),
                   error_class = 'worker_lease_expired'
             WHERE job_id = %s AND outcome = 'running'
            """,
            (row["id"],),
        )
        terminal = int(row["attempts"]) >= int(row["max_attempts"])
        if terminal:
            conn.execute(
                "UPDATE jobs SET state = 'dead', last_error = 'worker lease expired' WHERE id = %s",
                (row["id"],),
            )
        elif row["state"] == "leased":
            conn.execute(
                """
                UPDATE jobs SET state = 'queued', last_error = 'worker lease expired'
                 WHERE id = %s
                """,
                (row["id"],),
            )
        else:
            delay = min(60, 2 ** int(row["attempts"]))
            conn.execute(
                """
                UPDATE jobs
                   SET state = 'retry_wait', last_error = 'worker lease expired',
                       not_before = now() + make_interval(mins => %s)
                 WHERE id = %s
                """,
                (delay, row["id"]),
            )

    expired_alerts = list(
        conn.execute(
            """
            SELECT * FROM alert_outbox
            WHERE state = 'delivering' AND lease_expires_at < now()
            FOR UPDATE
            """
        ).fetchall()
    )
    for alert in expired_alerts:
        finish_alert(conn, alert, False, "delivery lease expired")
    return {"jobs": len(expired_jobs), "alerts": len(expired_alerts)}


def expired_evidence_candidates(conn: Connection, limit: int = 100) -> list[dict[str, Any]]:
    return list(
        conn.execute(
            """
        SELECT id, storage_key FROM evidence_objects
          WHERE expires_at IS NOT NULL AND expires_at < now()
          ORDER BY expires_at
          LIMIT %s
          FOR UPDATE SKIP LOCKED
        """,
            (limit,),
        ).fetchall()
    )


def expire_scan_plans(conn: Connection | CommandExecutor) -> int:
    """Mark unused operator preflight plans as expired after their deadline."""
    result = conn.execute(
        """
        UPDATE scan_plans
           SET state = 'expired'
         WHERE state = 'ready' AND expires_at <= now()
        """
    )
    return result.rowcount


def delete_evidence_rows(conn: Connection, evidence_ids: list[UUID]) -> int:
    if not evidence_ids:
        return 0
    result = conn.execute(
        "DELETE FROM evidence_objects WHERE id = ANY(%s)",
        (evidence_ids,),
    )
    return result.rowcount
