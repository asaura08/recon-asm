from __future__ import annotations

import os
import tempfile
from collections.abc import Mapping
from pathlib import Path

import yaml

from app.api.models import ProgramConfigPreview
from recon_asm.config import ProgramConfig, load_program


def preview_program_config(
    slug: str,
    payload: Mapping[str, object] | ProgramConfig,
    programs_dir: Path,
) -> ProgramConfigPreview:
    proposed = (
        payload if isinstance(payload, ProgramConfig) else ProgramConfig.model_validate(payload)
    )
    if proposed.program != slug:
        raise ValueError("program slug cannot be changed")
    current_path = programs_dir / f"{slug}.yaml"
    if not current_path.is_file() or current_path.is_symlink():
        raise ValueError("current program configuration is unavailable")
    current = load_program(current_path)
    current_payload = current.model_dump(mode="json")
    proposed_payload = proposed.model_dump(mode="json")
    return ProgramConfigPreview(
        program=slug,
        current_sha256=current.sha256(),
        proposed_sha256=proposed.sha256(),
        changed_sections=[
            key for key in proposed_payload if current_payload.get(key) != proposed_payload[key]
        ],
        proposed_config=proposed_payload,
    )


def queue_program_config(
    slug: str,
    payload: Mapping[str, object] | ProgramConfig,
    expected_current_sha256: str,
    programs_dir: Path,
    inbox_dir: Path,
) -> tuple[ProgramConfigPreview, str]:
    preview = preview_program_config(slug, payload, programs_dir)
    if preview.current_sha256 != expected_current_sha256:
        raise RuntimeError("program configuration changed after preview")
    if preview.current_sha256 == preview.proposed_sha256:
        raise ValueError("program configuration has no changes")

    inbox_dir.mkdir(parents=True, exist_ok=True)
    filename = f"{slug}.yaml"
    destination = inbox_dir / filename
    rendered = yaml.safe_dump(
        preview.proposed_config.model_dump(mode="json"),
        allow_unicode=True,
        default_flow_style=False,
        sort_keys=False,
    ).encode("utf-8")
    descriptor, temporary_name = tempfile.mkstemp(
        prefix=f".{filename}.",
        suffix=".part",
        dir=inbox_dir,
    )
    temporary = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(rendered)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary, 0o640)
        try:
            os.link(temporary, destination)
        except FileExistsError:
            raise RuntimeError(
                "a configuration update for this program is already pending"
            ) from None
        directory_fd = os.open(inbox_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary.unlink(missing_ok=True)
    return preview, filename
