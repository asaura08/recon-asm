from __future__ import annotations

import asyncio
import json
import logging
import os
import stat
import uuid
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import UTC, datetime
from pathlib import Path

from .scope_import import (
    MAX_SCOPE_CSV_BYTES,
    ProgramConfigUpdateResult,
    ScopeImportResult,
    apply_program_config,
    import_hackerone_scope_csv,
)

log = logging.getLogger(__name__)


def _environment_bool(name: str, default: bool) -> bool:
    value = os.getenv(name)
    if value is None:
        return default
    normalized = value.strip().lower()
    if normalized in {"1", "true", "yes"}:
        return True
    if normalized in {"0", "false", "no"}:
        return False
    raise ValueError(f"{name} must be true or false")


def _environment_int(name: str, default: int, *, minimum: int, maximum: int) -> int:
    value = int(os.getenv(name, str(default)))
    if not minimum <= value <= maximum:
        raise ValueError(f"{name} must be between {minimum} and {maximum}")
    return value


@dataclass(frozen=True)
class ScopeInboxSettings:
    inbox_root: Path
    programs_directory: Path
    enable_new: bool = True
    poll_seconds: int = 5
    stable_seconds: int = 5
    max_bytes: int = MAX_SCOPE_CSV_BYTES
    log_level: str = "INFO"

    @classmethod
    def from_env(cls) -> ScopeInboxSettings:
        return cls(
            inbox_root=Path(os.getenv("ASM_SCOPE_INBOX_DIR", "/scope-inbox")),
            programs_directory=Path(os.getenv("ASM_PROGRAMS_DIR", "/runtime/programs")),
            enable_new=_environment_bool("ASM_SCOPE_IMPORT_ENABLE_NEW", True),
            poll_seconds=_environment_int(
                "ASM_SCOPE_IMPORT_POLL_SECONDS", 5, minimum=1, maximum=300
            ),
            stable_seconds=_environment_int(
                "ASM_SCOPE_IMPORT_STABLE_SECONDS", 5, minimum=0, maximum=300
            ),
            max_bytes=_environment_int(
                "ASM_SCOPE_IMPORT_MAX_BYTES",
                MAX_SCOPE_CSV_BYTES,
                minimum=1024,
                maximum=100 * 1024 * 1024,
            ),
            log_level=os.getenv("ASM_LOG_LEVEL", "INFO").upper(),
        )

    @property
    def incoming(self) -> Path:
        return self.inbox_root / "incoming"

    @property
    def processing(self) -> Path:
        return self.inbox_root / "processing"

    @property
    def processed(self) -> Path:
        return self.inbox_root / "processed"

    @property
    def failed(self) -> Path:
        return self.inbox_root / "failed"


class ScopeInbox:
    def __init__(self, settings: ScopeInboxSettings) -> None:
        self.settings = settings
        self._observed: dict[Path, tuple[int, int]] = {}

    def ensure_directories(self) -> None:
        self.settings.programs_directory.mkdir(parents=True, exist_ok=True)
        for directory in (
            self.settings.incoming,
            self.settings.processing,
            self.settings.processed,
            self.settings.failed,
        ):
            directory.mkdir(parents=True, exist_ok=True)

    def _ready_files(self) -> list[Path]:
        now_ns = datetime.now(UTC).timestamp() * 1_000_000_000
        current: set[Path] = set()
        ready: list[Path] = []
        for candidate in sorted(self.settings.incoming.iterdir()):
            if candidate.suffix.lower() not in {".csv", ".yaml"}:
                continue
            current.add(candidate)
            try:
                file_stat = candidate.lstat()
            except FileNotFoundError:
                continue
            snapshot = (file_stat.st_size, file_stat.st_mtime_ns)
            previous = self._observed.get(candidate)
            self._observed[candidate] = snapshot
            age_seconds = (now_ns - file_stat.st_mtime_ns) / 1_000_000_000
            if previous == snapshot and age_seconds >= self.settings.stable_seconds:
                ready.append(candidate)
        for missing in set(self._observed).difference(current):
            self._observed.pop(missing, None)
        return ready

    def _claim(self, source: Path) -> Path:
        job_id = f"{datetime.now(UTC).strftime('%Y%m%dT%H%M%SZ')}-{uuid.uuid4().hex[:10]}"
        job_directory = self.settings.processing / job_id
        job_directory.mkdir(mode=0o770)
        claim = {
            "schema_version": 1,
            "claimed_at": datetime.now(UTC).isoformat(),
            "original_filename": source.name,
        }
        self._write_json(job_directory / "claim.json", claim)
        os.replace(source, job_directory / f"source{source.suffix.lower()}")
        self._observed.pop(source, None)
        return job_directory

    @staticmethod
    def _write_json(path: Path, payload: Mapping[str, object]) -> None:
        temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex}.tmp")
        try:
            with temporary.open("x", encoding="utf-8") as handle:
                json.dump(payload, handle, indent=2, ensure_ascii=False, sort_keys=True)
                handle.write("\n")
                handle.flush()
                os.fsync(handle.fileno())
            os.chmod(temporary, 0o640)
            os.replace(temporary, path)
        finally:
            temporary.unlink(missing_ok=True)

    @staticmethod
    def _source_name(job_directory: Path) -> str:
        claim_path = job_directory / "claim.json"
        if not claim_path.is_file() or claim_path.is_symlink():
            return "scope.csv"
        payload = json.loads(claim_path.read_text(encoding="utf-8"))
        value = payload.get("original_filename")
        return value if isinstance(value, str) and value else "scope.csv"

    def _archive_result(
        self,
        job_directory: Path,
        result: ScopeImportResult,
        source_name: str,
    ) -> dict[str, object]:
        if result.before_config is not None:
            (job_directory / "config.before.yaml").write_bytes(result.before_config)
            os.chmod(job_directory / "config.before.yaml", 0o640)
        (job_directory / "config.after.yaml").write_bytes(result.after_config)
        os.chmod(job_directory / "config.after.yaml", 0o640)
        receipt = result.receipt(source_name)
        self._write_json(job_directory / "receipt.json", receipt)
        destination = self.settings.processed / job_directory.name
        os.replace(job_directory, destination)
        return receipt

    def _archive_config_result(
        self,
        job_directory: Path,
        result: ProgramConfigUpdateResult,
        source_name: str,
    ) -> dict[str, object]:
        if result.before_config is not None:
            (job_directory / "config.before.yaml").write_bytes(result.before_config)
            os.chmod(job_directory / "config.before.yaml", 0o640)
        (job_directory / "config.after.yaml").write_bytes(result.after_config)
        os.chmod(job_directory / "config.after.yaml", 0o640)
        receipt = result.receipt(source_name)
        self._write_json(job_directory / "receipt.json", receipt)
        destination = self.settings.processed / job_directory.name
        os.replace(job_directory, destination)
        return receipt

    def _archive_failure(
        self,
        job_directory: Path,
        source_name: str,
        error: Exception,
    ) -> dict[str, object]:
        receipt: dict[str, object] = {
            "schema_version": 1,
            "status": "failed",
            "processed_at": datetime.now(UTC).isoformat(),
            "source_file": source_name,
            "error_type": type(error).__name__,
            "error": str(error)[:2000],
        }
        self._write_json(job_directory / "receipt.json", receipt)
        destination = self.settings.failed / job_directory.name
        os.replace(job_directory, destination)
        return receipt

    def _process_job(self, job_directory: Path) -> dict[str, object]:
        source_name = self._source_name(job_directory)
        source_path = job_directory / f"source{Path(source_name).suffix.lower()}"
        try:
            source_stat = source_path.lstat()
            if not stat.S_ISREG(source_stat.st_mode):
                raise ValueError("claimed scope input is not a regular file")
            if source_path.suffix == ".yaml":
                config_result = apply_program_config(
                    source_path,
                    self.settings.programs_directory,
                    source_name=source_name,
                )
                receipt = self._archive_config_result(
                    job_directory,
                    config_result,
                    source_name,
                )
                log.info(
                    "program config %s for %s from %s",
                    config_result.status,
                    config_result.program,
                    source_name,
                )
            else:
                result = import_hackerone_scope_csv(
                    source_path,
                    self.settings.programs_directory,
                    source_name=source_name,
                    enable_new=self.settings.enable_new,
                    max_bytes=self.settings.max_bytes,
                )
                receipt = self._archive_result(job_directory, result, source_name)
                log.info(
                    "scope import %s for %s from %s (%d domains, %d references)",
                    result.status,
                    result.program,
                    source_name,
                    len(result.parsed.domains),
                    len(result.parsed.reference_assets),
                )
            return receipt
        except Exception as exc:
            log.exception("scope import failed for %s", source_name)
            return self._archive_failure(job_directory, source_name, exc)

    def _recover_jobs(self) -> list[dict[str, object]]:
        receipts: list[dict[str, object]] = []
        for job_directory in sorted(self.settings.processing.iterdir()):
            if not job_directory.is_dir() or job_directory.is_symlink():
                continue
            if any((job_directory / name).is_file() for name in ("source.csv", "source.yaml")):
                receipts.append(self._process_job(job_directory))
                continue
            error = ValueError("incomplete claimed job has no supported source file")
            receipts.append(self._archive_failure(job_directory, "scope.csv", error))
        return receipts

    def process_once_sync(self) -> list[dict[str, object]]:
        self.ensure_directories()
        receipts = self._recover_jobs()
        for source in self._ready_files():
            try:
                job_directory = self._claim(source)
            except FileNotFoundError:
                continue
            receipts.append(self._process_job(job_directory))
        return receipts

    async def process_once(self) -> list[dict[str, object]]:
        return await asyncio.to_thread(self.process_once_sync)
