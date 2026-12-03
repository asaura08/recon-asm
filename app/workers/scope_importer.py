from __future__ import annotations

import asyncio
import logging
import signal

from recon_asm.logging import configure_logging
from recon_asm.scope_inbox import ScopeInbox, ScopeInboxSettings

log = logging.getLogger(__name__)


async def run_scope_importer() -> None:
    """Continuously import stable CSV files from the local scope inbox."""
    settings = ScopeInboxSettings.from_env()
    configure_logging(settings.log_level)
    inbox = ScopeInbox(settings)
    stopping = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGTERM, signal.SIGINT):
        loop.add_signal_handler(sig, stopping.set)

    log.info(
        "scope importer started: inbox=%s programs=%s enable_new=%s",
        settings.inbox_root,
        settings.programs_directory,
        settings.enable_new,
    )
    while not stopping.is_set():
        try:
            receipts = await inbox.process_once()
            if receipts:
                log.info("scope importer completed %d file(s)", len(receipts))
        except Exception:
            log.exception("scope importer tick failed")
        try:
            await asyncio.wait_for(stopping.wait(), timeout=settings.poll_seconds)
        except TimeoutError:
            continue
    log.info("scope importer stopped")


def main() -> None:
    """Run the asynchronous scope inbox service."""
    asyncio.run(run_scope_importer())


if __name__ == "__main__":
    main()
