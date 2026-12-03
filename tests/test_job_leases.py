from __future__ import annotations

from typing import Any
from uuid import UUID

import pytest

from app.workers.worker import _completion_state
from recon_asm import settings as settings_module
from recon_asm.db import LostJobLease, finish_job, renew_job_lease


class FakeResult:
    def __init__(self, rowcount: int) -> None:
        self.rowcount = rowcount


class FakeConnection:
    def __init__(self, *rowcounts: int) -> None:
        self.rowcounts = iter(rowcounts)
        self.calls: list[tuple[str, tuple[Any, ...]]] = []

    def execute(self, query: str, params: tuple[Any, ...] | None = None) -> FakeResult:
        assert params is not None
        self.calls.append((query, params))
        return FakeResult(next(self.rowcounts))


def _job() -> dict[str, Any]:
    return {
        "id": UUID("00000000-0000-0000-0000-000000000001"),
        "attempt_id": UUID("00000000-0000-0000-0000-000000000002"),
        "attempts": 2,
        "lease_owner": "worker-container-a",
    }


def test_stale_worker_cannot_finish_or_modify_its_attempt() -> None:
    connection = FakeConnection(0)

    with pytest.raises(LostJobLease, match="no longer owns"):
        finish_job(connection, _job(), "succeeded")

    assert len(connection.calls) == 1


def test_job_completion_is_bound_to_owner_and_attempt() -> None:
    connection = FakeConnection(1, 1)

    finish_job(connection, _job(), "succeeded", metrics={"assets": 3})

    job_query, job_params = connection.calls[0]
    attempt_query, attempt_params = connection.calls[1]
    assert "lease_expires_at > now()" in job_query
    assert job_params[-2:] == ("worker-container-a", 2)
    assert "outcome = 'running'" in attempt_query
    assert attempt_params[-1] == "worker-container-a"


def test_skipped_scanner_work_is_recorded_as_noop() -> None:
    assert _completion_state({"skipped": "empty_allowlist"}) == "noop"
    assert _completion_state({"results": 0}) == "succeeded"


def test_lease_renewal_requires_the_program_to_remain_enabled() -> None:
    connection = FakeConnection(1)
    job_id = UUID("00000000-0000-0000-0000-000000000001")

    renewed = renew_job_lease(
        connection,
        job_id,
        "worker-container-a",
    )

    query, params = connection.calls[0]
    assert renewed is True
    assert "p.id = j.program_id AND p.enabled" in query
    assert params == (10, job_id, "worker-container-a")


def test_worker_id_defaults_to_container_hostname(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("ASM_WORKER_ID", raising=False)
    monkeypatch.setattr(settings_module.socket, "gethostname", lambda: "container-a")

    assert settings_module._worker_id() == "worker-container-a"


def test_empty_explicit_worker_id_is_rejected(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("ASM_WORKER_ID", "  ")

    with pytest.raises(RuntimeError, match="must not be empty"):
        settings_module._worker_id()
