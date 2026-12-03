from __future__ import annotations

import asyncio
import logging
import signal
from datetime import UTC, datetime, timedelta
from typing import TypedDict, cast
from uuid import UUID

from redis.exceptions import RedisError

from recon_asm.db import (
    LostJobLease,
    claim_job,
    defer_job_for_budget,
    finish_job,
    renew_job_lease,
    transaction,
)
from recon_asm.evidence import EvidenceStore
from recon_asm.logging import configure_logging
from recon_asm.settings import Settings
from recon_asm.tools import ToolCancelled, ToolRunner
from recon_asm.worker import (
    BlockedPolicy,
    BlockedScope,
    BudgetDeferred,
    process_job,
    tool_versions,
)

from .redis_queue import create_redis_client, wait_for_work

log = logging.getLogger(__name__)


class Job(TypedDict):
    id: UUID
    attempt_id: UUID
    stage: str
    attempts: int
    max_attempts: int
    lease_owner: str


def _claim(settings: Settings) -> Job | None:
    with transaction(settings) as conn:
        return cast(Job | None, claim_job(conn, settings.worker_id))


def _finish(
    settings: Settings,
    job: Job,
    state: str,
    *,
    error: str | None = None,
    metrics: dict[str, object] | None = None,
) -> None:
    with transaction(settings) as conn:
        finish_job(conn, dict(job), state, error=error, metrics=metrics)


async def _finish_if_owned(
    settings: Settings,
    job: Job,
    state: str,
    *,
    error: str | None = None,
    metrics: dict[str, object] | None = None,
) -> bool:
    try:
        await asyncio.to_thread(_finish, settings, job, state, error=error, metrics=metrics)
    except LostJobLease as exc:
        log.warning("discarding completion for stale job attempt %s: %s", job["id"], exc)
        return False
    return True


def _defer_budget(settings: Settings, job: Job, error: str) -> None:
    now = datetime.now(UTC)
    next_window = now.replace(hour=0, minute=5, second=0, microsecond=0) + timedelta(days=1)
    with transaction(settings) as conn:
        defer_job_for_budget(conn, dict(job), not_before=next_window, reason=error)


async def _defer_budget_if_owned(settings: Settings, job: Job, error: str) -> bool:
    try:
        await asyncio.to_thread(_defer_budget, settings, job, error)
    except LostJobLease as exc:
        log.warning("discarding budget deferral for stale job attempt %s: %s", job["id"], exc)
        return False
    return True


def _completion_state(metrics: dict[str, object]) -> str:
    """Distinguish an intentional policy skip from executed work."""
    return "noop" if metrics.get("skipped") else "succeeded"


async def _heartbeat(
    settings: Settings,
    runner: ToolRunner,
    job: Job,
    stopping: asyncio.Event,
) -> None:
    while True:
        try:
            await asyncio.wait_for(stopping.wait(), timeout=30)
            return
        except TimeoutError:
            pass

        def renew() -> bool:
            with transaction(settings) as conn:
                return renew_job_lease(conn, job["id"], settings.worker_id)

        try:
            if not await asyncio.to_thread(renew):
                log.warning("job %s lost its lease or its program was paused", job["id"])
                await asyncio.to_thread(runner.cancel_current)
                return
        except Exception:
            log.exception("could not renew lease for job %s", job.get("id"))


async def _execute_job(
    settings: Settings,
    runner: ToolRunner,
    versions: dict[str, str],
    job: Job,
) -> None:
    runner.begin_job()
    heartbeat_stop = asyncio.Event()
    heartbeat = asyncio.create_task(_heartbeat(settings, runner, job, heartbeat_stop))
    try:
        metrics = await asyncio.to_thread(process_job, settings, runner, versions, job)
        completion_state = _completion_state(metrics)
        if await _finish_if_owned(settings, job, completion_state, metrics=metrics):
            log.info(
                "finished job %s state=%s metrics=%s",
                job["id"],
                completion_state,
                metrics,
            )
    except BlockedScope as exc:
        log.warning("job blocked by scope: %s", exc)
        await _finish_if_owned(settings, job, "blocked_scope", error=str(exc))
    except BlockedPolicy as exc:
        log.warning("job blocked by policy: %s", exc)
        await _finish_if_owned(settings, job, "blocked_policy", error=str(exc))
    except BudgetDeferred as exc:
        log.info("job deferred to next UTC budget window: %s", exc)
        await _defer_budget_if_owned(settings, job, str(exc))
    except LostJobLease as exc:
        log.warning("job attempt lost its lease: %s", exc)
    except ToolCancelled as exc:
        log.info("scanner job cancelled: %s", exc)
        await _finish_if_owned(settings, job, "cancelled", error=str(exc))
    except Exception as exc:
        log.exception("worker job failed")
        attempts = int(job["attempts"])
        max_attempts = int(job["max_attempts"])
        state = "retry_wait" if attempts < max_attempts else "dead"
        try:
            await _finish_if_owned(
                settings,
                job,
                state,
                error=f"{type(exc).__name__}: {exc}"[:2000],
            )
        except LostJobLease:
            pass
        except Exception:
            log.exception("could not update failed job state")
    finally:
        heartbeat_stop.set()
        await heartbeat


async def run_worker() -> None:
    """Claim durable jobs and run scanner pipelines without API coupling."""
    settings = Settings.from_env()
    configure_logging(settings.log_level)
    stopping = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stopping.set)
    runner = ToolRunner(EvidenceStore(settings.evidence_dir))
    versions = await asyncio.to_thread(tool_versions)
    redis_client = create_redis_client()
    log.info("async worker %s started with tools %s", settings.worker_id, versions)
    try:
        while not stopping.is_set():
            job = await asyncio.to_thread(_claim, settings)
            if job:
                log.info("claimed job %s stage=%s", job["id"], job["stage"])
                await _execute_job(settings, runner, versions, job)
                continue
            try:
                await wait_for_work(redis_client, settings.poll_seconds)
            except RedisError:
                log.warning("Redis unavailable; using PostgreSQL poll interval")
                try:
                    await asyncio.wait_for(stopping.wait(), timeout=settings.poll_seconds)
                except TimeoutError:
                    pass
    finally:
        await redis_client.aclose()
        log.info("async worker stopped")


def main() -> None:
    """Run the asynchronous scanner worker service."""
    asyncio.run(run_worker())


if __name__ == "__main__":
    main()
