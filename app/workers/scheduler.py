from __future__ import annotations

import asyncio
import logging
import signal

from redis.exceptions import RedisError

from recon_asm.logging import configure_logging
from recon_asm.scheduler import schedule_once
from recon_asm.settings import Settings

from .redis_queue import create_redis_client, notify_worker

log = logging.getLogger(__name__)


async def run_scheduler() -> None:
    """Continuously publish config revisions and durable PostgreSQL jobs."""
    settings = Settings.from_env()
    configure_logging(settings.log_level)
    stopping = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stopping.set)
    redis_client = create_redis_client()
    log.info("async scheduler started")
    try:
        while not stopping.is_set():
            try:
                counts = await asyncio.to_thread(schedule_once, settings)
                log.info("scheduler tick: %s", counts)
                if counts["queued"]:
                    try:
                        await notify_worker(redis_client)
                    except RedisError:
                        log.exception("Redis wake-up failed; PostgreSQL polling remains active")
            except Exception:
                log.exception("scheduler tick failed")
            try:
                await asyncio.wait_for(stopping.wait(), timeout=60)
            except TimeoutError:
                continue
    finally:
        await redis_client.aclose()
        log.info("async scheduler stopped")


def main() -> None:
    """Run the asynchronous scheduler service."""
    asyncio.run(run_scheduler())


if __name__ == "__main__":
    main()
