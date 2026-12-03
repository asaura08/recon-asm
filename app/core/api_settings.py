from __future__ import annotations

import os
import re
from dataclasses import dataclass
from pathlib import Path
from urllib.parse import urlsplit


def _optional_secret(path_name: str, value_name: str, default_path: str) -> str | None:
    path_value = os.getenv(path_name, default_path)
    if path_value:
        path = Path(path_value)
        if path.is_file():
            value = path.read_text(encoding="utf-8").strip()
            return value or None
    value = os.getenv(value_name, "").strip()
    return value or None


def _required_secret(path_name: str, value_name: str) -> str:
    value = _optional_secret(path_name, value_name, "")
    if value is None:
        raise RuntimeError(f"set {path_name} (preferred) or {value_name}")
    return value


def _positive_int(name: str, default: int) -> int:
    value = int(os.getenv(name, str(default)))
    if value < 1:
        raise RuntimeError(f"{name} must be positive")
    return value


@dataclass(frozen=True, slots=True)
class APISettings:
    database_host: str
    database_port: int
    database_name: str
    database_user: str
    database_password: str | None
    api_token: str | None
    allowed_hosts: tuple[str, ...]
    connect_timeout_seconds: int = 3
    docs_enabled: bool = False
    webhook_url: str | None = None
    webhook_poll_seconds: int = 5
    instance_id: str = "api-1"
    programs_dir: Path = Path("/runtime/programs")
    scope_inbox_dir: Path = Path("/scope-inbox/incoming")
    nuclei_allowlist: Path = Path("/app/config/nuclei-allowlist.txt")
    build_sha: str = "unknown"

    @classmethod
    def from_env(cls) -> APISettings:
        allowed_hosts = tuple(
            host.strip()
            for host in os.getenv(
                "ASM_API_ALLOWED_HOSTS",
                "localhost,127.0.0.1,[::1],api",
            ).split(",")
            if host.strip()
        )
        if not allowed_hosts or any("*" in host for host in allowed_hosts):
            raise RuntimeError("ASM_API_ALLOWED_HOSTS must contain exact host names")
        webhook_url = _optional_secret(
            "ASM_WEBHOOK_URL_FILE",
            "ASM_WEBHOOK_URL",
            "/run/secrets/webhook_url",
        )
        if webhook_url is not None:
            parsed = urlsplit(webhook_url)
            if parsed.scheme != "https" or not parsed.hostname:
                raise RuntimeError("ASM webhook URL must be an absolute HTTPS URL")
        build_sha = os.getenv("ASM_BUILD_SHA", "unknown").strip().lower()
        if build_sha != "unknown" and re.fullmatch(r"[0-9a-f]{7,64}", build_sha) is None:
            raise RuntimeError("ASM_BUILD_SHA must be a Git SHA or 'unknown'")
        return cls(
            database_host=os.getenv("ASM_DATABASE_HOST", "postgres"),
            database_port=_positive_int("ASM_DATABASE_PORT", 5432),
            database_name=os.getenv("ASM_DATABASE_NAME", "asm"),
            database_user=os.getenv("ASM_DATABASE_USER", "asm_api"),
            database_password=_optional_secret(
                "ASM_DATABASE_PASSWORD_FILE",
                "ASM_DATABASE_PASSWORD",
                "/run/secrets/api_database_password",
            ),
            api_token=_optional_secret(
                "ASM_API_TOKEN_FILE",
                "ASM_API_TOKEN",
                "/run/secrets/api_token",
            ),
            allowed_hosts=allowed_hosts,
            connect_timeout_seconds=_positive_int(
                "ASM_DATABASE_CONNECT_TIMEOUT_SECONDS",
                3,
            ),
            docs_enabled=os.getenv("ASM_API_DOCS", "false").lower() in {"1", "true", "yes"},
            webhook_url=webhook_url,
            webhook_poll_seconds=_positive_int("ASM_WEBHOOK_POLL_SECONDS", 5),
            instance_id=os.getenv("ASM_API_INSTANCE_ID", "api-1"),
            programs_dir=Path(os.getenv("ASM_PROGRAMS_DIR", "/runtime/programs")),
            scope_inbox_dir=Path(os.getenv("ASM_SCOPE_INBOX_DIR", "/scope-inbox/incoming")),
            nuclei_allowlist=Path(
                os.getenv("ASM_NUCLEI_ALLOWLIST", "/app/config/nuclei-allowlist.txt")
            ),
            build_sha=build_sha,
        )

    def require_database_password(self) -> str:
        if self.database_password is None:
            return _required_secret(
                "ASM_DATABASE_PASSWORD_FILE",
                "ASM_DATABASE_PASSWORD",
            )
        return self.database_password
