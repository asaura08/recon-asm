from __future__ import annotations

import os
import socket
from dataclasses import dataclass
from pathlib import Path


def _read_secret(path_env: str, value_env: str) -> str:
    path = os.getenv(path_env)
    if path:
        return Path(path).read_text(encoding="utf-8").strip()
    value = os.getenv(value_env)
    if value:
        return value
    raise RuntimeError(f"set {path_env} (preferred) or {value_env}")


def _read_optional_secret(path_env: str, value_env: str) -> str | None:
    path = os.getenv(path_env)
    if path and Path(path).exists():
        return Path(path).read_text(encoding="utf-8").strip() or None
    return os.getenv(value_env) or None


def _worker_id() -> str:
    configured = os.getenv("ASM_WORKER_ID")
    if configured is not None:
        worker_id = configured.strip()
        if not worker_id:
            raise RuntimeError("ASM_WORKER_ID must not be empty")
        return worker_id
    hostname = socket.gethostname().strip()
    if not hostname:
        raise RuntimeError("could not derive worker id from hostname")
    return f"worker-{hostname}"


@dataclass(frozen=True)
class Settings:
    database_host: str
    database_port: int
    database_name: str
    database_user: str
    database_password: str
    programs_dir: Path
    evidence_dir: Path
    nuclei_allowlist: Path
    nuclei_templates: Path
    poll_seconds: int
    worker_id: str
    log_level: str
    webhook_url: str | None

    @classmethod
    def from_env(cls) -> Settings:
        return cls(
            database_host=os.getenv("ASM_DATABASE_HOST", "postgres"),
            database_port=int(os.getenv("ASM_DATABASE_PORT", "5432")),
            database_name=os.getenv("ASM_DATABASE_NAME", "asm"),
            database_user=os.getenv("ASM_DATABASE_USER", "asm"),
            database_password=_read_secret("ASM_DATABASE_PASSWORD_FILE", "ASM_DATABASE_PASSWORD"),
            programs_dir=Path(os.getenv("ASM_PROGRAMS_DIR", "/runtime/programs")),
            evidence_dir=Path(os.getenv("ASM_EVIDENCE_DIR", "/data/evidence")),
            nuclei_allowlist=Path(
                os.getenv("ASM_NUCLEI_ALLOWLIST", "/app/config/nuclei-allowlist.txt")
            ),
            nuclei_templates=Path(os.getenv("ASM_NUCLEI_TEMPLATES", "/data/nuclei-templates")),
            poll_seconds=max(2, int(os.getenv("ASM_POLL_SECONDS", "10"))),
            worker_id=_worker_id(),
            log_level=os.getenv("ASM_LOG_LEVEL", "INFO").upper(),
            webhook_url=_read_optional_secret("ASM_WEBHOOK_URL_FILE", "ASM_WEBHOOK_URL"),
        )

    @property
    def conninfo(self) -> str:
        # psycopg keyword values are escaped by connect() when passed separately;
        # this string is used only for display-free internal connection setup.
        return (
            f"host={self.database_host} port={self.database_port} "
            f"dbname={self.database_name} user={self.database_user} "
            f"password={self.database_password}"
        )
