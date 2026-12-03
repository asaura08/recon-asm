from __future__ import annotations

import os
from pathlib import Path

from redis.asyncio import Redis

WAKEUP_QUEUE = "asm:jobs:wakeup"


def _read_password() -> str:
    secret_path = os.getenv("ASM_REDIS_PASSWORD_FILE")
    if secret_path:
        return Path(secret_path).read_text(encoding="utf-8").strip()
    return os.getenv("ASM_REDIS_PASSWORD", "")


def create_redis_client() -> Redis:
    """Create the Redis wake-up client used by scheduler and workers."""
    return Redis(
        host=os.getenv("ASM_REDIS_HOST", "redis"),
        port=int(os.getenv("ASM_REDIS_PORT", "6379")),
        username=os.getenv("ASM_REDIS_USER", "asm"),
        password=_read_password(),
        decode_responses=True,
        socket_connect_timeout=3,
        socket_timeout=15,
        health_check_interval=30,
    )


async def notify_worker(client: Redis) -> None:
    """Publish one bounded wake-up token; PostgreSQL remains authoritative."""
    await client.lpush(WAKEUP_QUEUE, "work")
    await client.ltrim(WAKEUP_QUEUE, 0, 31)


async def wait_for_work(client: Redis, timeout_seconds: int) -> None:
    """Wait for a queue notification, returning on timeout."""
    await client.brpop(WAKEUP_QUEUE, timeout=max(1, timeout_seconds))
