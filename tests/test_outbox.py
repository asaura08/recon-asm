from __future__ import annotations

from uuid import UUID

from app.core import outbox
from app.core.api_settings import APISettings


class FakeConnection:
    def __init__(self) -> None:
        self.query: str | None = None
        self.params: tuple[object, ...] = ()
        self.closed = False

    async def execute(
        self,
        query: str,
        params: tuple[object, ...],
    ) -> None:
        self.query = query
        self.params = params

    async def close(self) -> None:
        self.closed = True


async def test_finish_alert_is_bound_to_the_claiming_instance(monkeypatch) -> None:
    connection = FakeConnection()

    async def open_connection(_: APISettings) -> FakeConnection:
        return connection

    monkeypatch.setattr(outbox, "open_api_connection", open_connection)
    settings = APISettings(
        database_host="postgres",
        database_port=5432,
        database_name="asm",
        database_user="asm_api",
        database_password="password",
        api_token="token-with-enough-entropy",
        allowed_hosts=("localhost",),
        instance_id="api-test",
    )
    alert_id = UUID("00000000-0000-0000-0000-000000000004")

    await outbox._finish_alert(settings, alert_id, False, "temporary failure")

    assert connection.query == "SELECT asm_api_finish_alert(%s, %s, %s, %s)"
    assert connection.params == (
        alert_id,
        "api-test",
        False,
        "temporary failure",
    )
    assert connection.closed is True
