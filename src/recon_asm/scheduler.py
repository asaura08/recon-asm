from __future__ import annotations

import hashlib
import logging
import os
from datetime import UTC, datetime
from pathlib import Path

from .config import ProgramConfig, load_program
from .db import (
    delete_evidence_rows,
    enqueue_job,
    expire_scan_plans,
    expired_evidence_candidates,
    reap_expired_work,
    sync_program,
    transaction,
)
from .settings import Settings

log = logging.getLogger(__name__)


def _bucket(interval_minutes: int) -> int:
    return int(datetime.now(UTC).timestamp()) // (interval_minutes * 60)


def _load_directory(path: Path) -> list[ProgramConfig]:
    programs: list[ProgramConfig] = []
    slugs: set[str] = set()
    for file in sorted(path.glob("*.yaml")):
        try:
            config = load_program(file)
        except Exception:
            log.exception("invalid program config %s", file)
            continue
        if config.program in slugs:
            log.error("duplicate program slug %s in %s; ignoring duplicate", config.program, file)
            continue
        slugs.add(config.program)
        programs.append(config)
    return programs


def schedule_once(settings: Settings) -> dict[str, int]:
    programs = _load_directory(settings.programs_dir)
    counts = {
        "synced": 0,
        "queued": 0,
        "disabled_missing": 0,
        "reaped_jobs": 0,
        "reaped_alerts": 0,
        "expired_evidence": 0,
        "expired_scan_plans": 0,
    }
    with transaction(settings) as conn:
        reaped = reap_expired_work(conn)
        counts["reaped_jobs"] = reaped["jobs"]
        counts["reaped_alerts"] = reaped["alerts"]
        counts["expired_scan_plans"] = expire_scan_plans(conn)
        expired_evidence = expired_evidence_candidates(conn)
        seen: list[str] = []
        for config in programs:
            state = sync_program(conn, config)
            counts["synced"] += 1
            seen.append(config.program)
            if not config.enabled or not config.features.passive_recon:
                continue
            bucket = _bucket(config.schedule.passive_interval_minutes)
            dedupe = hashlib.sha256(
                f"{state['program_id']}|passive_discovery|{config.sha256()}|{bucket}".encode()
            ).hexdigest()
            job_id = enqueue_job(
                conn,
                program_id=state["program_id"],
                revision_id=state["revision_id"],
                stage="passive_discovery",
                subject_type="program",
                subject_id=state["program_id"],
                reason="scheduled_passive_recon",
                dedupe_key=dedupe,
                payload={"config_sha256": config.sha256(), "bucket": bucket},
                priority=100,
            )
            counts["queued"] += int(job_id is not None)
        if seen:
            result = conn.execute(
                """
                UPDATE programs
                   SET enabled = false, paused_reason = 'config_missing'
                 WHERE enabled AND NOT (slug::text = ANY(%s))
                """,
                (seen,),
            )
        else:
            result = conn.execute(
                """
                UPDATE programs SET enabled = false, paused_reason = 'config_missing'
                 WHERE enabled
                """
            )
        counts["disabled_missing"] = result.rowcount

        evidence_root = Path(os.path.abspath(settings.evidence_dir))
        deleted_ids = []
        for evidence in expired_evidence:
            storage_path = Path(str(evidence["storage_key"]))
            candidate = storage_path if storage_path.is_absolute() else evidence_root / storage_path
            candidate = Path(os.path.abspath(candidate))
            try:
                candidate.relative_to(evidence_root)
            except ValueError:
                log.error("refusing to remove evidence path outside store: %s", storage_path)
                continue
            try:
                candidate.unlink(missing_ok=True)
            except OSError:
                log.exception("could not remove expired evidence file %s", candidate)
                continue
            deleted_ids.append(evidence["id"])
        counts["expired_evidence"] = delete_evidence_rows(conn, deleted_ids)
    return counts
