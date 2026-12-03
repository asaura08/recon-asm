from __future__ import annotations

import csv
import fcntl
import hashlib
import io
import ipaddress
import json
import os
import re
import stat
import tempfile
import unicodedata
from dataclasses import asdict, dataclass
from datetime import UTC, datetime
from pathlib import Path
from typing import Literal
from urllib.parse import urlsplit

import yaml

from .config import ProgramConfig, ScopeConfig, load_program

MAX_SCOPE_CSV_BYTES = 5 * 1024 * 1024
MAX_SCOPE_CSV_ROWS = 20_000
REQUIRED_COLUMNS = frozenset({"identifier", "asset_type", "eligible_for_submission"})
TRUE_VALUES = frozenset({"1", "true", "yes"})
FALSE_VALUES = frozenset({"0", "false", "no", ""})


@dataclass(frozen=True)
class ImportedAsset:
    identifier: str
    asset_type: str
    eligible_for_submission: bool
    eligible_for_bounty: bool
    max_severity: str | None
    instruction: str
    disposition: str


@dataclass(frozen=True)
class ParsedScope:
    source_sha256: str
    total_rows: int
    eligible_rows: int
    domains: tuple[str, ...]
    cidrs: tuple[str, ...]
    network_assets: tuple[ImportedAsset, ...]
    reference_assets: tuple[ImportedAsset, ...]
    ignored_assets: tuple[ImportedAsset, ...]


@dataclass(frozen=True)
class ScopeImportResult:
    status: Literal["created", "updated", "unchanged"]
    program: str
    program_name: str
    enabled: bool
    config_path: Path
    metadata_path: Path
    previous_config_sha256: str | None
    config_sha256: str
    parsed: ParsedScope
    warnings: tuple[str, ...]
    before_config: bytes | None
    after_config: bytes

    def receipt(self, source_name: str) -> dict[str, object]:
        return {
            "schema_version": 1,
            "status": self.status,
            "processed_at": datetime.now(UTC).isoformat(),
            "source_file": source_name,
            "source_sha256": self.parsed.source_sha256,
            "program": self.program,
            "program_name": self.program_name,
            "program_enabled": self.enabled,
            "config_path": str(self.config_path),
            "metadata_path": str(self.metadata_path),
            "previous_config_sha256": self.previous_config_sha256,
            "config_sha256": self.config_sha256,
            "counts": {
                "rows": self.parsed.total_rows,
                "eligible_rows": self.parsed.eligible_rows,
                "domains": len(self.parsed.domains),
                "cidrs": len(self.parsed.cidrs),
                "reference_assets": len(self.parsed.reference_assets),
                "ignored_assets": len(self.parsed.ignored_assets),
            },
            "domains": list(self.parsed.domains),
            "cidrs": list(self.parsed.cidrs),
            "reference_assets": [asdict(item) for item in self.parsed.reference_assets],
            "ignored_assets": [asdict(item) for item in self.parsed.ignored_assets],
            "warnings": list(self.warnings),
        }


@dataclass(frozen=True)
class ProgramConfigUpdateResult:
    status: Literal["created", "updated", "unchanged"]
    program: str
    program_name: str
    enabled: bool
    config_path: Path
    previous_config_sha256: str | None
    config_sha256: str
    changed_sections: tuple[str, ...]
    before_config: bytes | None
    after_config: bytes

    def receipt(self, source_name: str) -> dict[str, object]:
        return {
            "schema_version": 1,
            "kind": "program_config",
            "status": self.status,
            "processed_at": datetime.now(UTC).isoformat(),
            "source_file": source_name,
            "program": self.program,
            "program_name": self.program_name,
            "program_enabled": self.enabled,
            "config_path": str(self.config_path),
            "previous_config_sha256": self.previous_config_sha256,
            "config_sha256": self.config_sha256,
            "changed_sections": list(self.changed_sections),
        }


def _parse_bool(value: str, *, field: str, row_number: int) -> bool:
    normalized = value.strip().lower()
    if normalized in TRUE_VALUES:
        return True
    if normalized in FALSE_VALUES:
        return False
    raise ValueError(f"row {row_number}: invalid {field} value {value!r}")


def _normalize_domain(identifier: str) -> str:
    value = identifier.strip()
    if not value:
        raise ValueError("empty URL asset identifier")

    if "://" in value:
        parsed = urlsplit(value)
        if (
            parsed.scheme.lower() not in {"http", "https"}
            or not parsed.hostname
            or parsed.username
            or parsed.password
            or parsed.port is not None
            or parsed.query
            or parsed.fragment
            or parsed.path not in {"", "/"}
        ):
            raise ValueError("URL asset cannot be represented as an exact hostname")
        value = parsed.hostname
    elif any(character in value for character in "/@?#:"):
        raise ValueError("URL asset cannot be represented as an exact hostname")

    try:
        ipaddress.ip_address(value.removeprefix("*."))
    except ValueError:
        pass
    else:
        raise ValueError("IP-valued URL assets require an explicit IP asset type")

    return ScopeConfig(domains=[value]).domains[0]


def _row_asset(
    row: dict[str, str],
    *,
    identifier: str,
    asset_type: str,
    disposition: str,
    row_number: int,
) -> ImportedAsset:
    bounty_value = row.get("eligible_for_bounty", "")
    eligible_for_bounty = _parse_bool(
        bounty_value,
        field="eligible_for_bounty",
        row_number=row_number,
    )
    return ImportedAsset(
        identifier=identifier,
        asset_type=asset_type,
        eligible_for_submission=_parse_bool(
            row["eligible_for_submission"],
            field="eligible_for_submission",
            row_number=row_number,
        ),
        eligible_for_bounty=eligible_for_bounty,
        max_severity=row.get("max_severity", "").strip().lower() or None,
        instruction=row.get("instruction", "").strip(),
        disposition=disposition,
    )


def parse_hackerone_scope_csv(
    path: Path,
    *,
    max_bytes: int = MAX_SCOPE_CSV_BYTES,
) -> ParsedScope:
    """Parse a HackerOne scope export without broadening URL entries."""
    file_stat = path.lstat()
    if not stat.S_ISREG(file_stat.st_mode):
        raise ValueError(f"scope input must be a regular file: {path}")
    if file_stat.st_size > max_bytes:
        raise ValueError(f"scope input exceeds {max_bytes} bytes")

    raw = path.read_bytes()
    if b"\x00" in raw:
        raise ValueError("scope input contains NUL bytes")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise ValueError("scope input must be UTF-8 CSV") from exc

    reader = csv.DictReader(io.StringIO(text, newline=""))
    if reader.fieldnames is None:
        raise ValueError("scope CSV has no header")
    fieldnames = [field.strip() for field in reader.fieldnames]
    if len(fieldnames) != len(set(fieldnames)):
        raise ValueError("scope CSV has duplicate column names")
    missing = sorted(REQUIRED_COLUMNS.difference(fieldnames))
    if missing:
        raise ValueError(f"scope CSV is missing required columns: {', '.join(missing)}")
    reader.fieldnames = fieldnames

    domains: set[str] = set()
    cidrs: set[str] = set()
    network_assets: list[ImportedAsset] = []
    reference_assets: list[ImportedAsset] = []
    ignored_assets: list[ImportedAsset] = []
    total_rows = 0
    eligible_rows = 0

    try:
        for row_number, raw_row in enumerate(reader, start=2):
            total_rows += 1
            if total_rows > MAX_SCOPE_CSV_ROWS:
                raise ValueError(f"scope CSV exceeds {MAX_SCOPE_CSV_ROWS} rows")
            if None in raw_row:
                raise ValueError(f"row {row_number}: contains extra unnamed fields")
            row = {key: (value or "") for key, value in raw_row.items()}
            identifier = row["identifier"].strip()
            asset_type = row["asset_type"].strip().upper()
            if not identifier or not asset_type:
                raise ValueError(f"row {row_number}: identifier and asset_type are required")
            eligible = _parse_bool(
                row["eligible_for_submission"],
                field="eligible_for_submission",
                row_number=row_number,
            )
            if not eligible:
                ignored_assets.append(
                    _row_asset(
                        row,
                        identifier=identifier,
                        asset_type=asset_type,
                        disposition="not_eligible_for_submission",
                        row_number=row_number,
                    )
                )
                continue
            eligible_rows += 1

            if asset_type == "URL":
                try:
                    domain = _normalize_domain(identifier)
                except ValueError as exc:
                    reference_assets.append(
                        _row_asset(
                            row,
                            identifier=identifier,
                            asset_type=asset_type,
                            disposition=f"unsupported_url_scope:{exc}",
                            row_number=row_number,
                        )
                    )
                    continue
                domains.add(domain)
                network_assets.append(
                    _row_asset(
                        row,
                        identifier=domain,
                        asset_type=asset_type,
                        disposition="network_scope",
                        row_number=row_number,
                    )
                )
                continue

            if asset_type in {"CIDR", "IP_RANGE"}:
                try:
                    network = ipaddress.ip_network(identifier, strict=True)
                except ValueError as exc:
                    raise ValueError(f"row {row_number}: invalid CIDR {identifier!r}") from exc
                cidrs.add(str(network))
                network_assets.append(
                    _row_asset(
                        row,
                        identifier=str(network),
                        asset_type=asset_type,
                        disposition="network_scope",
                        row_number=row_number,
                    )
                )
                continue

            if asset_type in {"IP", "IP_ADDRESS"}:
                try:
                    address = ipaddress.ip_address(identifier)
                except ValueError as exc:
                    raise ValueError(f"row {row_number}: invalid IP {identifier!r}") from exc
                network = ipaddress.ip_network(address.exploded)
                cidrs.add(str(network))
                network_assets.append(
                    _row_asset(
                        row,
                        identifier=str(network),
                        asset_type=asset_type,
                        disposition="network_scope",
                        row_number=row_number,
                    )
                )
                continue

            reference_assets.append(
                _row_asset(
                    row,
                    identifier=identifier,
                    asset_type=asset_type,
                    disposition="reference_only",
                    row_number=row_number,
                )
            )
    except csv.Error as exc:
        raise ValueError(f"invalid scope CSV: {exc}") from exc

    if total_rows == 0:
        raise ValueError("scope CSV contains no data rows")
    if not domains and not cidrs:
        raise ValueError("scope CSV contains no supported eligible network assets")

    return ParsedScope(
        source_sha256=hashlib.sha256(raw).hexdigest(),
        total_rows=total_rows,
        eligible_rows=eligible_rows,
        domains=tuple(sorted(domains)),
        cidrs=tuple(sorted(cidrs)),
        network_assets=tuple(network_assets),
        reference_assets=tuple(reference_assets),
        ignored_assets=tuple(ignored_assets),
    )


def _slugify(value: str) -> str:
    ascii_value = unicodedata.normalize("NFKD", value).encode("ascii", "ignore").decode()
    slug = re.sub(r"[^a-z0-9]+", "-", ascii_value.lower()).strip("-")[:63].rstrip("-")
    if not re.fullmatch(r"[a-z0-9][a-z0-9-]{1,62}", slug):
        raise ValueError(f"cannot derive a valid program slug from {value!r}")
    return slug


def _export_label(source_name: str) -> str:
    stem = Path(source_name).stem
    match = re.fullmatch(
        r"scopes_for_(.+?)_at_\d{4}-\d{2}-\d{2}(?:_.+)?",
        stem,
        flags=re.IGNORECASE,
    )
    return match.group(1) if match else stem


def _display_name(label: str) -> str:
    acronyms = {"ai", "api", "ios", "ip", "vdp"}
    words = re.split(r"[^A-Za-z0-9]+", label)
    rendered = [word.upper() if word.lower() in acronyms else word.capitalize() for word in words]
    return " ".join(word for word in rendered if word)


def _existing_programs(directory: Path) -> dict[str, tuple[Path, ProgramConfig]]:
    programs: dict[str, tuple[Path, ProgramConfig]] = {}
    for path in sorted(directory.glob("*.yaml")):
        if path.is_symlink():
            raise ValueError(f"program config cannot be a symlink: {path}")
        config = load_program(path)
        if config.program in programs:
            raise ValueError(f"duplicate program slug: {config.program}")
        programs[config.program] = (path, config)
    return programs


def _resolve_program(
    directory: Path,
    source_name: str,
    program_override: str | None,
    imported_domains: tuple[str, ...],
) -> tuple[str, str, Path | None, ProgramConfig | None]:
    existing = _existing_programs(directory)
    label = _export_label(source_name)
    export_slug = _slugify(label)
    if program_override is not None:
        slug = _slugify(program_override)
        if slug != program_override:
            raise ValueError("--program must already be a normalized lowercase slug")
    elif export_slug in existing:
        slug = export_slug
    else:
        overlap: dict[str, int] = {}
        for candidate, (_, config) in existing.items():
            names_related = export_slug.startswith(f"{candidate}-") or candidate.startswith(
                f"{export_slug}-"
            )
            if not names_related:
                continue
            count = sum(
                1
                for domain in imported_domains
                if any(
                    domain == rule
                    or (rule.startswith("*.") and domain.endswith(rule[1:]))
                    or (domain.startswith("*.") and rule.endswith(domain[1:]))
                    for rule in config.scope.domains
                )
            )
            if count:
                overlap[candidate] = count
        if overlap:
            best_score = max(overlap.values())
            best = sorted(candidate for candidate, score in overlap.items() if score == best_score)
            if len(best) != 1:
                raise ValueError(
                    "scope overlaps multiple programs equally; use an exact filename or --program"
                )
            slug = best[0]
        else:
            slug = export_slug

    current = existing.get(slug)
    if current is not None:
        return slug, current[1].name, current[0], current[1]
    return slug, _display_name(label), None, None


def _atomic_write(path: Path, content: bytes, mode: int = 0o640) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    descriptor, temporary_name = tempfile.mkstemp(
        dir=path.parent,
        prefix=f".{path.name}.",
        suffix=".tmp",
    )
    temporary_path = Path(temporary_name)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(content)
            handle.flush()
            os.fsync(handle.fileno())
        os.chmod(temporary_path, mode)
        os.replace(temporary_path, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        temporary_path.unlink(missing_ok=True)


def _render_config(config: ProgramConfig) -> bytes:
    rendered = yaml.safe_dump(
        config.model_dump(mode="python"),
        allow_unicode=True,
        default_flow_style=False,
        sort_keys=False,
    )
    return rendered.encode("utf-8")


def _metadata_document(
    parsed: ParsedScope,
    *,
    source_name: str,
    program: str,
) -> bytes:
    payload = {
        "schema_version": 1,
        "program": program,
        "source": {
            "format": "hackerone_scope_csv",
            "filename": source_name,
            "sha256": parsed.source_sha256,
            "imported_at": datetime.now(UTC).isoformat(),
        },
        "domains": list(parsed.domains),
        "cidrs": list(parsed.cidrs),
        "network_assets": [asdict(item) for item in parsed.network_assets],
        "reference_assets": [asdict(item) for item in parsed.reference_assets],
        "ignored_assets": [asdict(item) for item in parsed.ignored_assets],
    }
    return (json.dumps(payload, indent=2, ensure_ascii=False, sort_keys=True) + "\n").encode()


def import_hackerone_scope_csv(
    source_path: Path,
    programs_directory: Path,
    *,
    source_name: str | None = None,
    program_override: str | None = None,
    enable_new: bool = False,
    max_bytes: int = MAX_SCOPE_CSV_BYTES,
) -> ScopeImportResult:
    """Apply one scope export atomically and retain a normalized audit snapshot."""
    source_name = source_name or source_path.name
    parsed = parse_hackerone_scope_csv(source_path, max_bytes=max_bytes)
    programs_directory.mkdir(parents=True, exist_ok=True)
    lock_path = programs_directory / ".scope-import.lock"
    with lock_path.open("a+b") as lock_handle:
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
        slug, name, existing_path, existing = _resolve_program(
            programs_directory,
            source_name,
            program_override,
            parsed.domains,
        )
        previous_sha256 = existing.sha256() if existing is not None else None
        before_config = existing_path.read_bytes() if existing_path is not None else None

        if existing is None:
            payload: dict[str, object] = {
                "program": slug,
                "name": name,
                "enabled": enable_new,
                "scope": {"domains": list(parsed.domains), "cidrs": list(parsed.cidrs)},
                "exclude": [],
                "limits": {
                    "requests_per_second_per_host": 1,
                    "concurrency_per_host": 1,
                    "global_concurrency": 5,
                    "timeout_seconds": 10,
                    "crawl_depth": 2,
                    "max_urls_per_origin": 150,
                    "nuclei_request_units_per_origin": 200,
                    "daily_request_budget": 5000,
                },
                "headers": {},
                "features": {
                    "passive_recon": True,
                    "bbot": True,
                    "port_scan": False,
                    "crawling": True,
                    "screenshots": True,
                    "nuclei": True,
                    "oast": False,
                    "fuzzing": False,
                },
                "schedule": {
                    "passive_interval_minutes": 120,
                    "http_refresh_minutes": 1440,
                    "change_confirmation_minutes": 10,
                    "deep_scan_cooldown_minutes": 1440,
                },
                "notes": "Managed from an imported scope CSV; exact network entries only.",
            }
            config_path = programs_directory / f"{slug}.yaml"
            if config_path.exists() or config_path.is_symlink():
                raise ValueError(f"refusing to overwrite unrecognized config path: {config_path}")
        else:
            payload = existing.model_dump(mode="python")
            payload["scope"] = {
                "domains": list(parsed.domains),
                "cidrs": list(parsed.cidrs),
            }
            config_path = existing_path
            if config_path is None:
                raise RuntimeError("existing program path was not retained")

        config = ProgramConfig.model_validate(payload)
        after_config = _render_config(config)
        status: Literal["created", "updated", "unchanged"]
        if existing is None:
            status = "created"
            _atomic_write(config_path, after_config)
        elif config.sha256() == existing.sha256():
            status = "unchanged"
            if before_config is None:
                raise RuntimeError("existing config bytes were not retained")
            after_config = before_config
        else:
            status = "updated"
            _atomic_write(config_path, after_config)

        reloaded = load_program(config_path)
        if reloaded.sha256() != config.sha256():
            raise RuntimeError("program config failed post-write verification")

        metadata_path = programs_directory / f"{slug}.scope.json"
        _atomic_write(
            metadata_path,
            _metadata_document(parsed, source_name=source_name, program=slug),
        )

        warnings: list[str] = []
        if parsed.reference_assets:
            warnings.append(
                f"{len(parsed.reference_assets)} eligible non-network or path-scoped assets "
                "were retained as reference-only metadata"
            )
        if parsed.ignored_assets:
            warnings.append(
                f"{len(parsed.ignored_assets)} assets not eligible for submission were ignored"
            )
        if parsed.cidrs and not config.features.port_scan:
            warnings.append("CIDRs were retained, but automated port scanning remains disabled")
        if existing is None and enable_new:
            warnings.append("new program was enabled automatically with conservative limits")

        return ScopeImportResult(
            status=status,
            program=slug,
            program_name=config.name,
            enabled=config.enabled,
            config_path=config_path,
            metadata_path=metadata_path,
            previous_config_sha256=previous_sha256,
            config_sha256=config.sha256(),
            parsed=parsed,
            warnings=tuple(warnings),
            before_config=before_config,
            after_config=after_config,
        )


def apply_program_config(
    source_path: Path,
    programs_directory: Path,
    *,
    source_name: str | None = None,
) -> ProgramConfigUpdateResult:
    """Validate and atomically publish a complete program configuration."""
    source_name = source_name or source_path.name
    if source_path.stat().st_size > MAX_SCOPE_CSV_BYTES:
        raise ValueError(f"program config must not exceed {MAX_SCOPE_CSV_BYTES} bytes")
    config = load_program(source_path)
    if Path(source_name).stem != config.program:
        raise ValueError("program config filename must match its program slug")

    programs_directory.mkdir(parents=True, exist_ok=True)
    lock_path = programs_directory / ".scope-import.lock"
    with lock_path.open("a+b") as lock_handle:
        fcntl.flock(lock_handle.fileno(), fcntl.LOCK_EX)
        target = programs_directory / f"{config.program}.yaml"
        if target.is_symlink():
            raise ValueError(f"program config cannot be a symlink: {target}")
        existing = load_program(target) if target.is_file() else None
        before_config = target.read_bytes() if target.is_file() else None
        previous_sha256 = existing.sha256() if existing is not None else None
        after_config = _render_config(config)
        before_payload = existing.model_dump(mode="json") if existing is not None else {}
        after_payload = config.model_dump(mode="json")
        changed_sections = tuple(
            key for key in after_payload if before_payload.get(key) != after_payload[key]
        )

        status: Literal["created", "updated", "unchanged"]
        if existing is None:
            status = "created"
            _atomic_write(target, after_config)
        elif existing.sha256() == config.sha256():
            status = "unchanged"
            if before_config is None:
                raise RuntimeError("existing config bytes were not retained")
            after_config = before_config
        else:
            status = "updated"
            _atomic_write(target, after_config)

        reloaded = load_program(target)
        if reloaded.sha256() != config.sha256():
            raise RuntimeError("program config failed post-write verification")

        return ProgramConfigUpdateResult(
            status=status,
            program=config.program,
            program_name=config.name,
            enabled=config.enabled,
            config_path=target,
            previous_config_sha256=previous_sha256,
            config_sha256=config.sha256(),
            changed_sections=changed_sections,
            before_config=before_config,
            after_config=after_config,
        )
