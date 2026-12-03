from __future__ import annotations

import base64
import binascii
import os
import shutil
import tempfile
from pathlib import Path

import yaml

from app.api.models import ScopePreview, ScopePreviewRequest, ScopePublishRequest
from recon_asm.config import ProgramConfig, load_program
from recon_asm.scope_import import MAX_SCOPE_CSV_BYTES, import_hackerone_scope_csv


def _decoded_csv(encoded: str) -> bytes:
    try:
        raw = base64.b64decode(encoded, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise ValueError("scope content is not valid base64") from exc
    if not raw or len(raw) > MAX_SCOPE_CSV_BYTES:
        raise ValueError(f"scope CSV must contain 1 to {MAX_SCOPE_CSV_BYTES} bytes")
    return raw


def preview_scope(request: ScopePreviewRequest, programs_dir: Path) -> ScopePreview:
    raw = _decoded_csv(request.content_base64)
    with tempfile.TemporaryDirectory(prefix="scope-preview-") as temporary:
        root = Path(temporary)
        preview_programs = root / "programs"
        preview_programs.mkdir(mode=0o700)
        if programs_dir.is_dir():
            for source in programs_dir.glob("*.yaml"):
                if source.is_file() and not source.is_symlink():
                    shutil.copyfile(source, preview_programs / source.name)
        source_path = root / "scope.csv"
        source_path.write_bytes(raw)
        result = import_hackerone_scope_csv(
            source_path,
            preview_programs,
            source_name=request.filename,
            program_override=request.program,
            enable_new=True,
        )
        before_domains: set[str] = set()
        if result.before_config is not None:
            existing = ProgramConfig.model_validate(
                yaml.safe_load(result.before_config.decode("utf-8"))
            )
            before_domains.update(existing.scope.domains)
        proposed = load_program(result.config_path)
        after_domains = set(proposed.scope.domains)
        return ScopePreview(
            program=result.program,
            program_name=result.program_name,
            status=result.status,
            current_sha256=result.previous_config_sha256,
            proposed_sha256=result.config_sha256,
            domains=list(result.parsed.domains),
            cidrs=list(result.parsed.cidrs),
            added_domains=sorted(after_domains - before_domains),
            removed_domains=sorted(before_domains - after_domains),
            references=len(result.parsed.reference_assets),
            ignored=len(result.parsed.ignored_assets),
            warnings=list(result.warnings),
            proposed_config=proposed.model_dump(mode="json"),
        )


def queue_scope_publish(
    request: ScopePublishRequest,
    programs_dir: Path,
    inbox_dir: Path,
) -> tuple[ScopePreview, str]:
    preview = preview_scope(request, programs_dir)
    if preview.current_sha256 != request.expected_current_sha256:
        raise RuntimeError("program configuration changed after preview")

    raw = _decoded_csv(request.content_base64)
    inbox_dir.mkdir(parents=True, exist_ok=True)
    final_name = f"{request.program}.csv" if request.program else request.filename
    destination = inbox_dir / final_name
    if destination.exists() or destination.is_symlink():
        raise RuntimeError("a scope import for this filename is already pending")
    fd, temporary_name = tempfile.mkstemp(prefix=f".{final_name}.", suffix=".part", dir=inbox_dir)
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(fd, "wb") as handle:
            handle.write(raw)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary_path, 0o640)
        os.replace(temporary_path, destination)
        directory_fd = os.open(inbox_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary_path.unlink(missing_ok=True)
    return preview, final_name
