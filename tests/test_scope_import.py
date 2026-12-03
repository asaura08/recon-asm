from __future__ import annotations

import base64
import csv
import json
from pathlib import Path

import pytest
import yaml

from app.api.config_control import preview_program_config, queue_program_config
from app.api.models import ScopePreviewRequest, ScopePublishRequest
from app.api.scope_control import preview_scope, queue_scope_publish
from recon_asm.config import load_program
from recon_asm.scope_import import import_hackerone_scope_csv, parse_hackerone_scope_csv
from recon_asm.scope_inbox import ScopeInbox, ScopeInboxSettings

HEADERS = [
    "identifier",
    "asset_type",
    "instruction",
    "eligible_for_bounty",
    "eligible_for_submission",
    "max_severity",
]


def _write_csv(path: Path, rows: list[list[str]]) -> None:
    with path.open("w", encoding="utf-8", newline="") as handle:
        writer = csv.writer(handle)
        writer.writerow(HEADERS)
        writer.writerows(rows)


def _write_program(path: Path) -> None:
    payload = {
        "program": "acme",
        "name": "Acme VDP",
        "enabled": False,
        "scope": {"domains": ["api.acme.example"], "cidrs": []},
        "exclude": ["status.acme.example"],
        "headers": {"X-Research": "operator"},
        "features": {"port_scan": False},
        "notes": "preserve me",
    }
    path.write_text(yaml.safe_dump(payload, sort_keys=False), encoding="utf-8")


def _scope_rows() -> list[list[str]]:
    return [
        [
            "api.acme.example",
            "URL",
            "Exact production host",
            "true",
            "true",
            "critical",
        ],
        [
            "https://console.acme.example/",
            "URL",
            "",
            "false",
            "true",
            "high",
        ],
        [
            "https://github.com/acme/sdk ",
            "SOURCE_CODE",
            "",
            "true",
            "true",
            "critical",
        ],
        [
            "old.acme.example",
            "URL",
            "",
            "true",
            "false",
            "medium",
        ],
    ]


def test_import_updates_existing_program_without_losing_policy(tmp_path: Path) -> None:
    programs = tmp_path / "programs"
    programs.mkdir()
    config_path = programs / "acme.yaml"
    _write_program(config_path)
    source = tmp_path / "scopes_for_acme_vdp_at_2026-10-08_15_00_00_UTC.csv"
    _write_csv(source, _scope_rows())

    result = import_hackerone_scope_csv(source, programs, enable_new=True)

    assert result.status == "updated"
    assert result.program == "acme"
    config = load_program(config_path)
    assert config.enabled is False
    assert config.scope.domains == ["api.acme.example", "console.acme.example"]
    assert config.exclude == ["status.acme.example"]
    assert config.headers == {"X-Research": "operator"}
    assert config.notes == "preserve me"
    assert [item.identifier for item in result.parsed.reference_assets] == [
        "https://github.com/acme/sdk"
    ]
    assert [item.identifier for item in result.parsed.ignored_assets] == ["old.acme.example"]
    metadata = json.loads(result.metadata_path.read_text(encoding="utf-8"))
    assert metadata["reference_assets"][0]["asset_type"] == "SOURCE_CODE"

    second = import_hackerone_scope_csv(source, programs, enable_new=True)
    assert second.status == "unchanged"
    assert second.config_sha256 == result.config_sha256


def test_new_program_uses_conservative_defaults_and_requested_state(tmp_path: Path) -> None:
    programs = tmp_path / "programs"
    programs.mkdir()
    source = tmp_path / "scopes_for_new_cloud_vdp_at_2026-10-08_15_00_00_UTC.csv"
    _write_csv(
        source,
        [["api.new.example", "URL", "", "false", "true", "critical"]],
    )

    result = import_hackerone_scope_csv(source, programs, enable_new=True)

    assert result.status == "created"
    assert result.program == "new-cloud-vdp"
    config = load_program(programs / "new-cloud-vdp.yaml")
    assert config.enabled is True
    assert config.limits.requests_per_second_per_host == 1
    assert config.limits.global_concurrency == 5
    assert config.features.port_scan is False


def test_path_scoped_url_is_never_broadened_to_a_host(tmp_path: Path) -> None:
    source = tmp_path / "scope.csv"
    _write_csv(
        source,
        [
            ["safe.example", "URL", "", "false", "true", "high"],
            ["https://shared.example/product/", "URL", "", "true", "true", "high"],
        ],
    )

    parsed = parse_hackerone_scope_csv(source)

    assert parsed.domains == ("safe.example",)
    assert parsed.reference_assets[0].identifier == "https://shared.example/product/"
    assert parsed.reference_assets[0].disposition.startswith("unsupported_url_scope:")


def test_scope_overlap_does_not_update_an_unrelated_program(tmp_path: Path) -> None:
    programs = tmp_path / "programs"
    programs.mkdir()
    payload = {
        "program": "other",
        "name": "Other",
        "enabled": False,
        "scope": {"domains": ["shared.example"], "cidrs": []},
    }
    other_path = programs / "other.yaml"
    other_path.write_text(yaml.safe_dump(payload), encoding="utf-8")
    source = tmp_path / "scopes_for_acme_vdp_at_2026-10-08_15_00_00_UTC.csv"
    _write_csv(
        source,
        [["shared.example", "URL", "", "false", "true", "high"]],
    )

    result = import_hackerone_scope_csv(source, programs, enable_new=False)

    assert result.program == "acme-vdp"
    assert load_program(other_path).program == "other"
    assert (programs / "acme-vdp.yaml").is_file()


def test_invalid_csv_does_not_modify_existing_program(tmp_path: Path) -> None:
    programs = tmp_path / "programs"
    programs.mkdir()
    config_path = programs / "acme.yaml"
    _write_program(config_path)
    before = config_path.read_bytes()
    source = tmp_path / "acme.csv"
    source.write_text("identifier,asset_type\napi.acme.example,URL\n", encoding="utf-8")

    with pytest.raises(ValueError, match="missing required columns"):
        import_hackerone_scope_csv(source, programs)

    assert config_path.read_bytes() == before


def test_inbox_waits_for_a_stable_file_and_archives_receipt(tmp_path: Path) -> None:
    inbox_root = tmp_path / "inbox"
    programs = tmp_path / "programs"
    settings = ScopeInboxSettings(
        inbox_root=inbox_root,
        programs_directory=programs,
        stable_seconds=0,
        enable_new=True,
    )
    inbox = ScopeInbox(settings)
    inbox.ensure_directories()
    source = settings.incoming / "scopes_for_drop_test_at_2026-10-08_15_00_00_UTC.csv"
    _write_csv(
        source,
        [["drop.example", "URL", "", "false", "true", "critical"]],
    )

    assert inbox.process_once_sync() == []
    receipts = inbox.process_once_sync()

    assert len(receipts) == 1
    assert receipts[0]["status"] == "created"
    assert receipts[0]["program"] == "drop-test"
    assert not source.exists()
    archived = list(settings.processed.glob("*/receipt.json"))
    assert len(archived) == 1
    assert json.loads(archived[0].read_text(encoding="utf-8"))["status"] == "created"


def test_program_config_preview_queue_and_inbox_publish(tmp_path: Path) -> None:
    inbox_root = tmp_path / "inbox"
    programs = tmp_path / "programs"
    programs.mkdir()
    current_path = programs / "acme.yaml"
    _write_program(current_path)
    current = load_program(current_path)
    proposed = current.model_dump(mode="json")
    proposed["limits"]["daily_request_budget"] = 25000  # type: ignore[index]
    proposed["schedule"]["http_refresh_minutes"] = 720  # type: ignore[index]

    preview = preview_program_config("acme", proposed, programs)
    assert preview.changed_sections == ["limits", "schedule"]
    assert preview.current_sha256 == current.sha256()

    queued, filename = queue_program_config(
        "acme",
        proposed,
        preview.current_sha256,
        programs,
        inbox_root / "incoming",
    )
    assert queued.proposed_sha256 == preview.proposed_sha256
    assert filename == "acme.yaml"

    inbox = ScopeInbox(
        ScopeInboxSettings(
            inbox_root=inbox_root,
            programs_directory=programs,
            stable_seconds=0,
        )
    )
    inbox.ensure_directories()
    assert inbox.process_once_sync() == []
    receipts = inbox.process_once_sync()

    assert receipts[0]["kind"] == "program_config"
    assert receipts[0]["changed_sections"] == ["limits", "schedule"]
    updated = load_program(current_path)
    assert updated.limits.daily_request_budget == 25000
    assert updated.schedule.http_refresh_minutes == 720


def test_program_config_publish_rejects_stale_revision(tmp_path: Path) -> None:
    inbox = tmp_path / "incoming"
    programs = tmp_path / "programs"
    programs.mkdir()
    current_path = programs / "acme.yaml"
    _write_program(current_path)
    proposed = load_program(current_path).model_dump(mode="json")
    proposed["notes"] = "changed"

    with pytest.raises(RuntimeError, match="changed after preview"):
        queue_program_config("acme", proposed, "0" * 64, programs, inbox)


def test_program_config_publish_never_overwrites_pending_update(tmp_path: Path) -> None:
    inbox = tmp_path / "incoming"
    programs = tmp_path / "programs"
    programs.mkdir()
    current_path = programs / "acme.yaml"
    _write_program(current_path)
    current = load_program(current_path)
    proposed = current.model_dump(mode="json")
    proposed["notes"] = "first pending update"
    queue_program_config("acme", proposed, current.sha256(), programs, inbox)
    pending = (inbox / "acme.yaml").read_bytes()

    second = current.model_dump(mode="json")
    second["notes"] = "must not replace the first update"
    with pytest.raises(RuntimeError, match="already pending"):
        queue_program_config("acme", second, current.sha256(), programs, inbox)

    assert (inbox / "acme.yaml").read_bytes() == pending


def test_scope_preview_is_non_mutating_and_publish_is_atomic(tmp_path: Path) -> None:
    programs = tmp_path / "programs"
    programs.mkdir()
    config_path = programs / "acme.yaml"
    _write_program(config_path)
    before = config_path.read_bytes()
    source = tmp_path / "acme.csv"
    _write_csv(source, _scope_rows())
    encoded = base64.b64encode(source.read_bytes()).decode("ascii")

    preview = preview_scope(
        ScopePreviewRequest(
            filename="acme.csv",
            content_base64=encoded,
            program="acme",
        ),
        programs,
    )

    assert preview.status == "updated"
    assert preview.added_domains == ["console.acme.example"]
    assert config_path.read_bytes() == before

    inbox = tmp_path / "inbox"
    published, filename = queue_scope_publish(
        ScopePublishRequest(
            filename="acme.csv",
            content_base64=encoded,
            program="acme",
            expected_current_sha256=preview.current_sha256,
            reason="approved scope update",
        ),
        programs,
        inbox,
    )

    assert published.proposed_sha256 == preview.proposed_sha256
    assert filename == "acme.csv"
    assert (inbox / filename).read_bytes() == source.read_bytes()
    assert not list(inbox.glob("*.part"))
