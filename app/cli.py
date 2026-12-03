from __future__ import annotations

import hashlib
import json
from datetime import UTC, datetime
from pathlib import Path
from typing import Annotated, cast

import typer

from recon_asm.config import load_programs
from recon_asm.db import (
    enqueue_job,
    list_program_rows,
    recent_events,
    status_counts,
    sync_program,
    transaction,
)
from recon_asm.scope_import import import_hackerone_scope_csv
from recon_asm.settings import Settings
from recon_asm.worker import tool_versions

app = typer.Typer(no_args_is_help=True, help="Manage the scope-first recon ASM.")


def _print(value) -> None:
    typer.echo(json.dumps(value, indent=2, default=str, sort_keys=True))


@app.command("validate")
def validate_configs(
    directory: Annotated[
        Path,
        typer.Option("--directory", "-d"),
    ] = Path("/runtime/programs"),
) -> None:
    """Validate program YAML without touching the database or targets."""
    programs = load_programs(directory)
    _print(
        [
            {
                "program": item.program,
                "enabled": item.enabled,
                "config_sha256": item.sha256(),
                "domains": item.scope.domains,
                "excludes": item.exclude,
            }
            for item in programs
        ]
    )


@app.command("sync")
def sync_configs() -> None:
    """Validate and publish config revisions; this sends no target traffic."""
    settings = Settings.from_env()
    results = []
    with transaction(settings) as conn:
        for config in load_programs(settings.programs_dir):
            state = sync_program(conn, config)
            results.append({"program": config.program, **state})
    _print(results)


@app.command("import-scope")
def import_scope(
    source: Annotated[Path, typer.Argument(exists=True, dir_okay=False, readable=True)],
    directory: Annotated[Path, typer.Option("--directory", "-d")] = Path("/runtime/programs"),
    program: Annotated[str | None, typer.Option("--program")] = None,
    enable_new: Annotated[
        bool,
        typer.Option("--enable-new/--disable-new"),
    ] = False,
) -> None:
    """Import one HackerOne scope CSV without sending target traffic."""
    result = import_hackerone_scope_csv(
        source,
        directory,
        program_override=program,
        enable_new=enable_new,
    )
    _print(result.receipt(source.name))


@app.command("programs")
def programs() -> None:
    settings = Settings.from_env()
    with transaction(settings) as conn:
        _print(list_program_rows(conn))


@app.command("status")
def status() -> None:
    settings = Settings.from_env()
    with transaction(settings) as conn:
        _print(status_counts(conn))


@app.command("events")
def events(limit: Annotated[int, typer.Option(min=1, max=1000)] = 50) -> None:
    settings = Settings.from_env()
    with transaction(settings) as conn:
        _print(recent_events(conn, limit))


@app.command("scan")
def scan(program: str) -> None:
    """Queue one passive-first run for an enabled program."""
    settings = Settings.from_env()
    configs = [item for item in load_programs(settings.programs_dir) if item.program == program]
    if len(configs) != 1:
        raise typer.BadParameter(f"expected one config for {program}, found {len(configs)}")
    config = configs[0]
    if not config.enabled:
        raise typer.BadParameter(f"{program} is disabled in its YAML")
    nonce = datetime.now(UTC).isoformat()
    with transaction(settings) as conn:
        state = sync_program(conn, config)
        dedupe = hashlib.sha256(
            f"{state['program_id']}|manual_passive_discovery|{config.sha256()}|{nonce}".encode()
        ).hexdigest()
        job_id = enqueue_job(
            conn,
            program_id=state["program_id"],
            revision_id=state["revision_id"],
            stage="passive_discovery",
            subject_type="program",
            subject_id=state["program_id"],
            reason="manual_passive_recon",
            dedupe_key=dedupe,
            payload={"config_sha256": config.sha256(), "manual": True},
            priority=200,
        )
    _print({"job_id": job_id, "program": program})


@app.command("pause")
def pause(
    program: str,
    reason: Annotated[str, typer.Option()] = "operator_request",
) -> None:
    """Persistently pause one program until `resume` is used."""
    settings = Settings.from_env()
    with transaction(settings) as conn:
        row = conn.execute(
            """
            UPDATE programs SET enabled = false, paused_reason = %s
            WHERE slug = %s RETURNING id
            """,
            (f"manual:{reason}"[:1000], program),
        ).fetchone()
        if not row:
            raise typer.BadParameter(f"unknown program: {program}")
        program_row = cast(dict[str, object], row)
        conn.execute(
            """
            UPDATE jobs SET state = 'cancelled', last_error = 'program manually paused'
            WHERE program_id = %s AND state IN ('queued','retry_wait')
            """,
            (program_row["id"],),
        )
    _print({"program": program, "paused": True})


@app.command("resume")
def resume(program: str) -> None:
    """Clear a manual/automatic pause; YAML must also have enabled: true."""
    settings = Settings.from_env()
    configs = [item for item in load_programs(settings.programs_dir) if item.program == program]
    if len(configs) != 1 or not configs[0].enabled:
        raise typer.BadParameter("the program must exist exactly once and have enabled: true")
    with transaction(settings) as conn:
        row = conn.execute(
            "UPDATE programs SET enabled = true, paused_reason = NULL WHERE slug = %s RETURNING id",
            (program,),
        ).fetchone()
        if not row:
            raise typer.BadParameter(f"unknown program: {program}")
    _print({"program": program, "paused": False})


@app.command("tools")
def tools() -> None:
    """Print the effective scanner versions without target traffic."""
    _print(tool_versions())


if __name__ == "__main__":
    app()
