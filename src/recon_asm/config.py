from __future__ import annotations

import hashlib
import ipaddress
import json
import os
from pathlib import Path
from typing import Literal

import yaml
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator


class ScopeConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    domains: list[str] = Field(default_factory=list)
    cidrs: list[str] = Field(default_factory=list)

    @field_validator("domains")
    @classmethod
    def validate_domains(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for value in values:
            value = value.strip().lower().rstrip(".")
            base = value.removeprefix("*.")
            if not base or "." not in base or "*" in base:
                raise ValueError(f"invalid scoped domain: {value!r}")
            try:
                base = base.encode("idna").decode("ascii")
            except UnicodeError as exc:
                raise ValueError(f"invalid IDNA domain: {value!r}") from exc
            cleaned.append(f"*.{base}" if value.startswith("*.") else base)
        return sorted(set(cleaned))

    @field_validator("cidrs")
    @classmethod
    def validate_cidrs(cls, values: list[str]) -> list[str]:
        return sorted({str(ipaddress.ip_network(value, strict=True)) for value in values})

    @model_validator(mode="after")
    def require_network_scope(self) -> ScopeConfig:
        if not self.domains and not self.cidrs:
            raise ValueError("at least one scoped domain or CIDR is required")
        return self


class LimitsConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    requests_per_second_per_host: float = Field(default=2.0, gt=0, le=10)
    concurrency_per_host: int = Field(default=2, ge=1, le=5)
    global_concurrency: int = Field(default=10, ge=1, le=50)
    timeout_seconds: int = Field(default=10, ge=3, le=60)
    crawl_depth: int = Field(default=2, ge=1, le=3)
    max_urls_per_origin: int = Field(default=250, ge=1, le=2000)
    nuclei_request_units_per_origin: int = Field(default=300, ge=10, le=5000)
    daily_request_budget: int = Field(default=10000, ge=100, le=1_000_000)


class FeatureConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    passive_recon: bool = True
    bbot: bool = True
    port_scan: bool = False
    crawling: bool = True
    screenshots: bool = True
    nuclei: bool = True
    oast: Literal[False] = False
    fuzzing: Literal[False] = False


class ScheduleConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    passive_interval_minutes: int = Field(default=120, ge=30, le=10080)
    http_refresh_minutes: int = Field(default=1440, ge=60, le=10080)
    change_confirmation_minutes: int = Field(default=10, ge=2, le=120)
    deep_scan_cooldown_minutes: int = Field(default=1440, ge=60, le=10080)


class ProgramConfig(BaseModel):
    model_config = ConfigDict(extra="forbid")
    program: str = Field(pattern=r"^[a-z0-9][a-z0-9-]{1,62}$")
    name: str = Field(min_length=2, max_length=200)
    enabled: bool = False
    scope: ScopeConfig
    exclude: list[str] = Field(default_factory=list)
    limits: LimitsConfig = Field(default_factory=LimitsConfig)
    headers: dict[str, str] = Field(default_factory=dict)
    features: FeatureConfig = Field(default_factory=FeatureConfig)
    schedule: ScheduleConfig = Field(default_factory=ScheduleConfig)
    notes: str = ""

    @field_validator("exclude")
    @classmethod
    def validate_excludes(cls, values: list[str]) -> list[str]:
        cleaned: list[str] = []
        for value in values:
            value = value.strip().lower().rstrip(".")
            base = value.removeprefix("*.")
            if not base or "*" in base:
                raise ValueError(f"invalid excluded domain: {value!r}")
            base = base.encode("idna").decode("ascii")
            cleaned.append(f"*.{base}" if value.startswith("*.") else base)
        return sorted(set(cleaned))

    @field_validator("headers")
    @classmethod
    def safe_headers(cls, values: dict[str, str]) -> dict[str, str]:
        forbidden = {"host", "content-length", "transfer-encoding", "connection"}
        secret_bearing = {"authorization", "proxy-authorization", "cookie", "x-api-key"}
        for key, value in values.items():
            if key.lower() in forbidden or "\n" in key + value or "\r" in key + value:
                raise ValueError(f"unsafe custom header: {key!r}")
            if key.lower() in secret_bearing:
                raise ValueError(
                    f"credential-bearing headers are not allowed in program YAML: {key!r}"
                )
        return values

    @model_validator(mode="after")
    def reject_unimplemented_port_scan(self) -> ProgramConfig:
        if self.features.port_scan:
            raise ValueError(
                "automated port scanning is intentionally unavailable in this release; "
                "keep features.port_scan false"
            )
        return self

    def canonical_json(self) -> str:
        return json.dumps(self.model_dump(mode="json"), sort_keys=True, separators=(",", ":"))

    def sha256(self) -> str:
        return hashlib.sha256(self.canonical_json().encode()).hexdigest()


def load_program(path: Path) -> ProgramConfig:
    with path.open("r", encoding="utf-8") as handle:
        payload = yaml.safe_load(handle)
    if not isinstance(payload, dict):
        raise ValueError(f"{path}: expected a YAML object")
    return ProgramConfig.model_validate(payload)


def load_programs(directory: Path | None = None) -> list[ProgramConfig]:
    directory = directory or Path(os.getenv("ASM_PROGRAMS_DIR", "/runtime/programs"))
    programs: dict[str, ProgramConfig] = {}
    for path in sorted(directory.glob("*.yaml")):
        config = load_program(path)
        if config.program in programs:
            raise ValueError(f"duplicate program slug: {config.program}")
        programs[config.program] = config
    return list(programs.values())
