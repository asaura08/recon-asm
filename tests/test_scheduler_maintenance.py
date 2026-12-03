from __future__ import annotations

from recon_asm.db import expire_scan_plans


class _Result:
    rowcount = 3


class _Connection:
    def __init__(self) -> None:
        self.query = ""

    def execute(self, query: str, params: tuple[object, ...] | None = None) -> _Result:
        self.query = query
        return _Result()


def test_expire_scan_plans_only_updates_ready_deadlines() -> None:
    connection = _Connection()

    count = expire_scan_plans(connection)

    assert count == 3
    assert "state = 'ready'" in connection.query
    assert "expires_at <= now()" in connection.query
