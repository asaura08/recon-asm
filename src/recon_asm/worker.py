from __future__ import annotations

import hashlib
import json
import logging
import os
import re
import socket
import subprocess
import time
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any
from urllib.parse import parse_qsl, urljoin, urlsplit, urlunsplit

from . import __version__
from .config import ProgramConfig, load_program
from .db import (
    attach_run_evidence,
    create_change_event,
    create_discovery,
    due_hostnames,
    enqueue_job,
    finish_run,
    get_finding_context,
    get_web_asset,
    mark_web_assets_missing,
    record_dns,
    register_evidence,
    reserve_request_budget,
    start_run,
    transaction,
    upsert_endpoint,
    upsert_finding,
    upsert_web_observation,
)
from .evidence import StoredEvidence
from .scope import (
    Capability,
    host_decision,
    ip_decision,
    normalize_hostname,
    url_decision,
)
from .settings import Settings
from .tools import (
    ToolCancelled,
    ToolError,
    ToolRunner,
    controller_readable_directory,
    headers_argv,
    parse_jsonl,
    read_regular_file,
    scanner_workspace,
    temporary_input,
)

log = logging.getLogger(__name__)


class BlockedScope(RuntimeError):
    pass


class BlockedPolicy(RuntimeError):
    pass


class BudgetDeferred(RuntimeError):
    pass


DNS_HTTP_TRAFFIC_UNITS_PER_HOST = 18
SCREENSHOT_TRAFFIC_UNITS = 5
BBOT_BIN = "/usr/local/bin/bbot"
DNSX_BIN = "/usr/local/bin/dnsx"
GOWITNESS_BIN = "/usr/local/bin/gowitness"
HTTPX_BIN = "/usr/local/bin/httpx"
KATANA_BIN = "/usr/local/bin/katana"
NAABU_BIN = "/usr/local/bin/naabu"
NUCLEI_BIN = "/usr/local/bin/nuclei"
SUBFINDER_BIN = "/usr/local/bin/subfinder"


def _version(command: list[str]) -> str:
    try:
        version_env = {
            "HOME": "/tmp",
            "LANG": "C.UTF-8",
            "PATH": "/usr/local/bin:/usr/bin:/bin",
            "XDG_CONFIG_HOME": "/tmp/.config",
        }
        result = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=20,
            check=False,
            env=version_env,
        )
        output = ((result.stdout or "") + "\n" + (result.stderr or "")).strip()
        matches = re.findall(r"(?<!\d)v?(\d+\.\d+\.\d+)(?!\d)", output)
        return matches[0] if matches else (output.splitlines()[0][:200] if output else "unknown")
    except Exception:
        return "unknown"


def tool_versions() -> dict[str, str]:
    return {
        "recon-asm": __version__,
        "bbot": _version([BBOT_BIN, "--version"]),
        "subfinder": _version([SUBFINDER_BIN, "-version"]),
        "dnsx": _version([DNSX_BIN, "-version"]),
        "httpx": _version([HTTPX_BIN, "-version"]),
        "katana": _version([KATANA_BIN, "-version"]),
        "nuclei": _version([NUCLEI_BIN, "-version"]),
        "naabu": _version([NAABU_BIN, "-version"]),
        "gowitness": _version([GOWITNESS_BIN, "version"]),
    }


def _find_program(settings: Settings, slug: str) -> ProgramConfig:
    matches: list[ProgramConfig] = []
    for path in settings.programs_dir.glob("*.yaml"):
        config = load_program(path)
        if config.program == slug:
            matches.append(config)
    if len(matches) != 1:
        raise BlockedPolicy(f"expected one config for {slug}, found {len(matches)}")
    return matches[0]


def _scope_seeds(config: ProgramConfig) -> list[str]:
    return sorted({rule.removeprefix("*.") for rule in config.scope.domains})


def _passive_enumeration_roots(config: ProgramConfig) -> list[str]:
    """Return roots whose wildcard scope can accept discovered subdomains."""
    return sorted(
        {rule.removeprefix("*.") for rule in config.scope.domains if rule.startswith("*.")}
    )


def _discover_subfinder(
    config: ProgramConfig,
    runner: ToolRunner,
    evidence_sink: Callable[[StoredEvidence], None] | None = None,
) -> tuple[list[tuple[str, str]], list[Any]]:
    discoveries: list[tuple[str, str]] = []
    evidence = []
    for root in _passive_enumeration_roots(config):
        result = runner.run(
            [SUBFINDER_BIN, "-silent", "-all", "-duc", "-d", root],
            timeout=900,
            check=False,
        )
        if evidence_sink is None:
            evidence.append(result.evidence)
        else:
            evidence_sink(result.evidence)
        if result.exit_code != 0:
            log.warning("subfinder failed for %s", root)
            continue
        for line in result.stdout.decode(errors="replace").splitlines():
            if line.strip():
                discoveries.append(("subfinder", line.strip()))
    return discoveries, evidence


def _discover_bbot(
    config: ProgramConfig,
    runner: ToolRunner,
    evidence_sink: Callable[[StoredEvidence], None] | None = None,
) -> tuple[list[tuple[str, str]], list[Any]]:
    if not config.features.bbot:
        return [], []
    discoveries: list[tuple[str, str]] = []
    evidence = []
    for root in _passive_enumeration_roots(config):
        with scanner_workspace("bbot-") as output_path:
            output = str(output_path)
            scan_name = f"{config.program}-{int(time.time())}"
            argv = [
                BBOT_BIN,
                "-y",
                "-t",
                root,
                "-p",
                "subdomain-enum",
                "-rf",
                "passive",
                "-ef",
                "invasive",
                "loud",
                "-om",
                "json",
                "-o",
                output,
                "-n",
                scan_name,
                "--no-deps",
            ]
            if config.exclude:
                argv.extend(["-b", *config.exclude])
            result = runner.run(argv, timeout=1800, check=False)
            controller_readable_directory(Path(output))
            if evidence_sink is None:
                evidence.append(result.evidence)
            else:
                evidence_sink(result.evidence)
            if result.exit_code != 0:
                log.warning("BBOT failed for %s; keeping other passive sources", root)
                continue
            for root, directories, files in os.walk(output, followlinks=False):
                directories[:] = [name for name in directories if not Path(root, name).is_symlink()]
                if "output.json" not in files:
                    continue
                content = read_regular_file(Path(root, "output.json"), 32 * 1024 * 1024)
                if content is None:
                    continue
                for line in content.decode(encoding="utf-8", errors="replace").splitlines():
                    try:
                        event = json.loads(line)
                    except json.JSONDecodeError:
                        continue
                    if str(event.get("type", "")).upper() == "DNS_NAME" and isinstance(
                        event.get("data"), str
                    ):
                        discoveries.append(("bbot", event["data"]))
    return discoveries, evidence


def _dns_rows(config: ProgramConfig, runner: ToolRunner, hostnames: list[str]):
    if not hostnames:
        return [], None
    global_rate = min(100, max(10, int(config.limits.requests_per_second_per_host * 10)))
    with temporary_input(hostnames) as input_file:
        result = runner.run(
            [
                DNSX_BIN,
                "-silent",
                "-j",
                "-omit-raw",
                "-a",
                "-aaaa",
                "-cname",
                "-resp",
                "-auto-wildcard",
                "-rl",
                str(global_rate),
                "-retry",
                "2",
                "-timeout",
                "3s",
                "-duc",
                "-l",
                str(input_file),
            ],
            timeout=max(300, len(hostnames) * 4),
            check=False,
        )
    if result.exit_code != 0:
        raise ToolError(result)
    return parse_jsonl(result.stdout), result.evidence


def _http_rows(config: ProgramConfig, runner: ToolRunner, hostnames: list[str]):
    if not hostnames:
        return [], None
    rate = max(1, int(config.limits.requests_per_second_per_host))
    argv = [
        HTTPX_BIN,
        "-silent",
        "-json",
        "-sc",
        "-cl",
        "-ct",
        "-location",
        "-favicon",
        "-hash",
        "sha256",
        "-rt",
        "-title",
        "-server",
        "-td",
        "-kb",
        "-tls-grab",
        "-ip",
        "-cname",
        "-duc",
        "-rl",
        str(rate),
        "-threads",
        str(config.limits.global_concurrency),
        "-timeout",
        str(config.limits.timeout_seconds),
        *headers_argv(config),
    ]
    with temporary_input(hostnames) as input_file:
        result = runner.run(
            argv + ["-l", str(input_file)], timeout=max(600, len(hostnames) * 10), check=False
        )
    if result.exit_code != 0:
        raise ToolError(result)
    return parse_jsonl(result.stdout), result.evidence


def _list_value(row: dict[str, Any], key: str) -> list[str]:
    value = row.get(key, [])
    if isinstance(value, str):
        return [value]
    if isinstance(value, list):
        return [str(item) for item in value if item]
    return []


def _dns_host(row: dict[str, Any]) -> str | None:
    for key in ("host", "input", "name"):
        if row.get(key):
            try:
                return normalize_hostname(str(row[key]))
            except ValueError:
                return None
    return None


def _dns_rrsets(row: dict[str, Any]) -> dict[str, list[str]]:
    return {
        "a": sorted(set(_list_value(row, "a"))),
        "aaaa": sorted(set(_list_value(row, "aaaa"))),
        "cname": sorted(set(_list_value(row, "cname"))),
    }


def _milliseconds(value: Any) -> int | None:
    if isinstance(value, (int, float)):
        return max(0, int(float(value) * 1000 if float(value) < 1000 else float(value)))
    if isinstance(value, str):
        match = re.search(r"([0-9.]+)\s*(ms|s)?", value)
        if match:
            number = float(match.group(1))
            return max(0, int(number * 1000 if match.group(2) == "s" else number))
    return None


def _http_observation(row: dict[str, Any]) -> dict[str, Any]:
    hash_value = row.get("hash")
    hashes = hash_value if isinstance(hash_value, dict) else {}
    body_hash = hashes.get("body_sha256") or row.get("body_sha256")
    body_length = row.get("content_length")
    tls = row.get("tls")
    tls_fingerprint = row.get("tls_fingerprint")
    if tls_fingerprint is None and isinstance(tls, dict):
        tls_fingerprint = hashlib.sha256(
            json.dumps(tls, sort_keys=True, separators=(",", ":"), default=str).encode()
        ).hexdigest()
    tech = sorted({str(value) for value in _list_value(row, "tech")})
    knowledgebase = row.get("knowledgebase")
    if isinstance(knowledgebase, dict):
        page_type = knowledgebase.get("PageType") or knowledgebase.get("page_type")
    elif isinstance(knowledgebase, str):
        page_type = knowledgebase
    else:
        page_type = row.get("page_type")
    headers = {
        key: value
        for key, value in {
            "server": row.get("webserver"),
            "content-type": row.get("content_type"),
            "page-type": page_type,
        }.items()
        if value is not None
    }
    material = {
        "status_code": row.get("status_code"),
        "title": str(row.get("title") or "").strip()[:500],
        "technologies": tech,
        "server": row.get("webserver"),
        "content_type": row.get("content_type"),
        "redirect_location": row.get("location"),
        "favicon_hash": row.get("favicon"),
        "body_hash": body_hash,
        "body_length": body_length,
        "tls_fingerprint": tls_fingerprint,
        "page_type": page_type,
    }
    fingerprint = hashlib.sha256(
        json.dumps(material, sort_keys=True, separators=(",", ":"), default=str).encode()
    ).hexdigest()
    return {
        **material,
        "headers": headers,
        "response_ms": _milliseconds(row.get("time") or row.get("response_time")),
        "material_fingerprint": fingerprint,
    }


def _origin(row: dict[str, Any]) -> tuple[str, str, int, str] | None:
    raw_url = str(row.get("url") or row.get("input") or "")
    try:
        parsed = urlsplit(raw_url)
        if parsed.scheme not in {"http", "https"} or not parsed.hostname:
            return None
        host = normalize_hostname(parsed.hostname)
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        default = (parsed.scheme == "https" and port == 443) or (
            parsed.scheme == "http" and port == 80
        )
        netloc = host if default else f"{host}:{port}"
        return f"{parsed.scheme}://{netloc}", parsed.scheme, port, host
    except (ValueError, UnicodeError):
        return None


def _score_web(
    host: str, observation: dict[str, Any], *, new_hostname: bool, new_origin: bool, changed: bool
):
    components: dict[str, int] = {}
    if new_hostname:
        components["new_hostname"] = 10
    if new_origin:
        components["new_http_origin"] = 15
    if changed:
        components["material_http_change"] = 15
    if re.search(r"(^|[.-])(admin|staging|stage|dev|beta|internal|sso)([.-]|$)", host):
        components["interesting_hostname"] = 15
    technologies = " ".join(observation.get("technologies", [])).lower()
    if any(
        name in technologies
        for name in ("jenkins", "grafana", "keycloak", "gitlab", "argocd", "graphql")
    ):
        components["interesting_technology"] = 15
    page_type = str(observation.get("headers", {}).get("page-type", "")).lower()
    if page_type in {"parked", "parking"}:
        components["parked_page"] = -40
    if page_type in {"error", "errorpage"}:
        components["error_page"] = -30
    score = max(0, min(100, sum(components.values())))
    return score, components


def _context_components(host: str, technologies: Any) -> dict[str, int]:
    components: dict[str, int] = {}
    if re.search(r"(^|[.-])(admin|staging|stage|dev|beta|internal|sso)([.-]|$)", host):
        components["interesting_hostname"] = 15
    if isinstance(technologies, dict):
        values = technologies.keys()
    elif isinstance(technologies, list):
        values = technologies
    else:
        values = [technologies] if technologies else []
    technology_text = " ".join(str(item) for item in values).lower()
    if any(
        name in technology_text
        for name in ("jenkins", "grafana", "keycloak", "gitlab", "argocd", "graphql")
    ):
        components["interesting_technology"] = 15
    return components


def _assert_origin_resolves_public(
    config: ProgramConfig,
    origin: str,
    capability: Capability,
) -> None:
    """Re-resolve an origin immediately before an active scanner invocation."""
    parsed = urlsplit(origin)
    if parsed.scheme not in {"http", "https"} or not parsed.hostname:
        raise BlockedScope("invalid_active_origin")
    port = parsed.port or (443 if parsed.scheme == "https" else 80)
    try:
        resolved = {
            item[4][0]
            for item in socket.getaddrinfo(
                parsed.hostname,
                port,
                type=socket.SOCK_STREAM,
            )
        }
    except OSError as exc:
        raise BlockedScope("active_origin_dns_failed") from exc
    if not resolved:
        raise BlockedScope("active_origin_dns_empty")
    for raw_address in resolved:
        address = str(raw_address)
        decision = ip_decision(config, address, capability)
        if not decision.allowed:
            raise BlockedScope(f"active_origin_ip_{decision.reason}")


def _assert_redirect_in_scope(
    config: ProgramConfig,
    origin: str,
    redirect_location: object,
    capability: Capability,
) -> None:
    if not isinstance(redirect_location, str) or not redirect_location.strip():
        return
    destination = urljoin(f"{origin}/", redirect_location.strip())
    decision = url_decision(config, destination, capability)
    if not decision.allowed:
        raise BlockedScope(f"redirect_{decision.reason}")


def _queue_deep_jobs(
    conn,
    job,
    config: ProgramConfig,
    web_asset_id,
    event_id,
    source_components: dict[str, int],
) -> int:
    queued = 0
    stages: list[tuple[str, bool, int]] = [
        ("crawl", config.features.crawling, 70),
        ("screenshot", config.features.screenshots, 60),
        ("nuclei_scan", config.features.nuclei, 50),
    ]
    for stage, enabled, priority in stages:
        if not enabled:
            continue
        recent = conn.execute(
            """
            SELECT 1 FROM jobs
            WHERE program_id = %s AND subject_type = 'web_asset'
              AND subject_id = %s AND stage = %s
              AND created_at >= now() - make_interval(mins => %s)
            LIMIT 1
            """,
            (
                job["program_id"],
                web_asset_id,
                stage,
                config.schedule.deep_scan_cooldown_minutes,
            ),
        ).fetchone()
        if recent:
            continue
        dedupe = hashlib.sha256(f"{event_id}|{stage}".encode()).hexdigest()
        result = enqueue_job(
            conn,
            program_id=job["program_id"],
            revision_id=job["revision_id"],
            stage=stage,
            subject_type="web_asset",
            subject_id=web_asset_id,
            reason="new_or_materially_changed_web_asset",
            dedupe_key=dedupe,
            payload={
                "change_event_id": str(event_id),
                "source_score_components": source_components,
            },
            priority=priority,
        )
        queued += int(result is not None)
    return queued


def _inherited_change_components(job: dict[str, Any]) -> dict[str, int]:
    payload = job.get("payload")
    if not isinstance(payload, dict):
        return {}
    raw = payload.get("source_score_components")
    if not isinstance(raw, dict):
        return {}
    inherited: dict[str, int] = {}
    expected = {"new_hostname": 10, "new_http_origin": 15, "material_http_change": 15}
    for key, points in expected.items():
        if raw.get(key) == points:
            inherited[key] = points
    return inherited


def _reserve_stage_budget(
    settings: Settings,
    job: dict[str, Any],
    config: ProgramConfig,
    *,
    category: str,
    units: int,
) -> dict[str, int]:
    with transaction(settings) as conn:
        reservation = reserve_request_budget(
            conn,
            program_id=job["program_id"],
            job_id=job["id"],
            stage=job["stage"],
            category=f"{category}:attempt-{job['attempts']}",
            requested_subjects=1,
            unit_cost=units,
            daily_limit=config.limits.daily_request_budget,
        )
    if reservation["subjects"] != 1:
        raise BudgetDeferred(
            f"daily traffic budget exhausted for {category}; "
            f"need {units}, remaining {reservation['remaining']}"
        )
    return reservation


def process_passive(
    settings: Settings, runner: ToolRunner, versions: dict[str, str], job, config: ProgramConfig
):
    stats = {
        "discoveries": 0,
        "accepted": 0,
        "rejected": 0,
        "dns_resolved": 0,
        "http_alive": 0,
        "changes": 0,
        "deep_jobs": 0,
    }
    with transaction(settings) as conn:
        run_id = start_run(conn, job, "passive_discovery", versions)

    def persist_tool_evidence(evidence: StoredEvidence) -> None:
        # Passive discovery can span many tools. Register each completed result
        # immediately so a later cancellation cannot strand it on disk.
        with transaction(settings) as conn:
            register_evidence(conn, evidence)

    try:
        discovered: list[tuple[str, str]] = [("scope_seed", root) for root in _scope_seeds(config)]
        subfinder, _evidence = _discover_subfinder(config, runner, persist_tool_evidence)
        discovered.extend(subfinder)
        bbot, _evidence = _discover_bbot(config, runner, persist_tool_evidence)
        discovered.extend(bbot)

        new_asset_ids: set[Any] = set()
        http_hosts_seen: set[str] = set()
        with transaction(settings) as conn:
            seen_pairs = set()
            for source, raw in discovered:
                pair = (source, raw.lower().rstrip("."))
                if pair in seen_pairs:
                    continue
                seen_pairs.add(pair)
                stats["discoveries"] += 1
                try:
                    normalized = normalize_hostname(raw)
                    decision = host_decision(config, normalized, Capability.PASSIVE)
                except (ValueError, UnicodeError):
                    normalized = raw.strip().lower()[:1000] or "invalid"
                    decision = type(
                        "Decision", (), {"allowed": False, "reason": "invalid_hostname"}
                    )()
                asset_id, is_new = create_discovery(
                    conn,
                    program_id=job["program_id"],
                    run_id=run_id,
                    source=source,
                    raw_value=raw[:4000],
                    normalized_value=normalized[:1000],
                    allowed=decision.allowed,
                    rejection_reason=None if decision.allowed else decision.reason,
                )
                if decision.allowed:
                    stats["accepted"] += 1
                    if is_new and asset_id:
                        new_asset_ids.add(asset_id)
                        score, components = _score_web(
                            normalized, {}, new_hostname=True, new_origin=False, changed=False
                        )
                        create_change_event(
                            conn,
                            program_id=job["program_id"],
                            subject_type="asset",
                            subject_id=asset_id,
                            kind="new_hostname",
                            previous=None,
                            current={"hostname": normalized},
                            score=score,
                            components=components,
                        )
                else:
                    stats["rejected"] += 1

            due = due_hostnames(
                conn,
                job["program_id"],
                config.schedule.http_refresh_minutes,
                limit=5000,
            )
            reservation = reserve_request_budget(
                conn,
                program_id=job["program_id"],
                job_id=job["id"],
                stage=job["stage"],
                category=f"dns_http_batch:attempt-{job['attempts']}",
                requested_subjects=len(due),
                unit_cost=DNS_HTTP_TRAFFIC_UNITS_PER_HOST,
                daily_limit=config.limits.daily_request_budget,
            )
            hosts = due[: reservation["subjects"]]
            stats["budget_units"] = reservation["units"]
            stats["budget_remaining"] = reservation["remaining"]
            stats["budget_deferred_hosts"] = max(0, len(due) - len(hosts))

        by_host = {row["hostname"]: row for row in hosts}
        dns_rows, dns_evidence = _dns_rows(config, runner, list(by_host))
        dns_evidence_id = None
        valid_hosts: list[str] = []
        resolved = set()
        with transaction(settings) as conn:
            if dns_evidence:
                dns_evidence_id = register_evidence(conn, dns_evidence)
            for row in dns_rows:
                host = _dns_host(row)
                if not host or host not in by_host:
                    continue
                resolved.add(host)
                rrsets = _dns_rrsets(row)
                addresses = rrsets["a"] + rrsets["aaaa"]
                safe = bool(addresses) and all(
                    ip_decision(config, address, Capability.ACTIVE_HTTP).allowed
                    for address in addresses
                )
                record_dns(
                    conn,
                    program_id=job["program_id"],
                    run_id=run_id,
                    asset_id=by_host[host]["id"],
                    rrsets=rrsets,
                    successful=bool(addresses),
                    rcode="NOERROR" if addresses else None,
                    evidence_id=dns_evidence_id,
                )
                if safe:
                    valid_hosts.append(host)
                    stats["dns_resolved"] += 1
            for host, asset in by_host.items():
                if host not in resolved:
                    record_dns(
                        conn,
                        program_id=job["program_id"],
                        run_id=run_id,
                        asset_id=asset["id"],
                        rrsets={},
                        successful=False,
                        rcode=None,
                        evidence_id=dns_evidence_id,
                    )

        http_rows, http_evidence = _http_rows(config, runner, valid_hosts)
        with transaction(settings) as conn:
            http_evidence_id = register_evidence(conn, http_evidence) if http_evidence else None
            status_pressure = 0
            for row in http_rows:
                parsed = _origin(row)
                if not parsed:
                    continue
                origin, scheme, port, host = parsed
                if (
                    host not in by_host
                    or not url_decision(config, origin, Capability.ACTIVE_HTTP).allowed
                ):
                    continue
                http_hosts_seen.add(host)
                observation = _http_observation(row)
                if observation["status_code"] in {429, 503}:
                    status_pressure += 1
                change = upsert_web_observation(
                    conn,
                    program_id=job["program_id"],
                    run_id=run_id,
                    hostname_asset_id=by_host[host]["id"],
                    origin=origin,
                    scheme=scheme,
                    port=port,
                    observation=observation,
                    evidence_id=http_evidence_id,
                )
                stats["http_alive"] += 1
                if not change["is_new"] and not change["changed"]:
                    continue
                kind = "new_web_asset" if change["is_new"] else "material_http_change"
                score, components = _score_web(
                    host,
                    observation,
                    new_hostname=by_host[host]["id"] in new_asset_ids,
                    new_origin=change["is_new"],
                    changed=change["changed"],
                )
                event_id = create_change_event(
                    conn,
                    program_id=job["program_id"],
                    subject_type="web_asset",
                    subject_id=change["web_asset_id"],
                    kind=kind,
                    previous=change["previous"],
                    current=change["current"],
                    score=score,
                    components=components,
                )
                if event_id:
                    stats["changes"] += 1
                    stats["deep_jobs"] += _queue_deep_jobs(
                        conn,
                        job,
                        config,
                        change["web_asset_id"],
                        event_id,
                        components,
                    )
            missing_asset_ids = [
                asset["id"] for host, asset in by_host.items() if host not in http_hosts_seen
            ]
            if missing_asset_ids:
                mark_web_assets_missing(conn, missing_asset_ids)
            if len(http_rows) >= 20 and status_pressure / len(http_rows) >= 0.5:
                conn.execute(
                    """
                    UPDATE programs
                       SET enabled = false,
                           paused_reason = 'automatic_backoff_429_503'
                     WHERE id = %s
                    """,
                    (job["program_id"],),
                )
                stats["circuit_breaker"] = True
            finish_run(conn, run_id, "succeeded", stats)
        return stats
    except ToolCancelled as exc:
        with transaction(settings) as conn:
            finish_run(conn, run_id, "cancelled", stats, str(exc)[:1000])
        raise
    except ToolError as exc:
        with transaction(settings) as conn:
            evidence_id = register_evidence(conn, exc.result.evidence)
            attach_run_evidence(conn, run_id, evidence_id)
            finish_run(conn, run_id, "failed", stats, str(exc)[:1000])
        raise
    except Exception as exc:
        with transaction(settings) as conn:
            finish_run(conn, run_id, "failed", stats, str(exc)[:1000])
        raise


def _endpoint_from_row(row: dict[str, Any]) -> tuple[str, str] | None:
    candidates = [row.get("url"), row.get("endpoint")]
    request = row.get("request")
    if isinstance(request, dict):
        candidates.extend([request.get("endpoint"), request.get("url")])
        method = str(request.get("method") or "GET").upper()
    else:
        method = "GET"
    for candidate in candidates:
        if isinstance(candidate, str) and candidate.startswith(("http://", "https://")):
            return candidate, method
    return None


def process_crawl(
    settings: Settings, runner: ToolRunner, versions, job, config: ProgramConfig, web
):
    origin = web["canonical_origin"]
    decision = url_decision(config, origin, Capability.CRAWL)
    if not decision.allowed:
        raise BlockedScope(decision.reason)
    _assert_redirect_in_scope(
        config,
        origin,
        web.get("redirect_location"),
        Capability.CRAWL,
    )
    _assert_origin_resolves_public(config, origin, Capability.CRAWL)
    reservation = _reserve_stage_budget(
        settings,
        job,
        config,
        category="crawl",
        units=config.limits.max_urls_per_origin,
    )
    with transaction(settings) as conn:
        run_id = start_run(conn, job, "crawl", versions)
    argv = [
        KATANA_BIN,
        "-u",
        origin,
        "-silent",
        "-j",
        "-or",
        "-ob",
        "-fs",
        "fqdn",
        "-d",
        str(config.limits.crawl_depth),
        "-mdp",
        str(config.limits.max_urls_per_origin),
        "-c",
        str(config.limits.concurrency_per_host),
        "-p",
        str(config.limits.concurrency_per_host),
        "-hrl",
        str(max(1, int(config.limits.requests_per_second_per_host))),
        "-duc",
    ] + headers_argv(config)
    try:
        result = runner.run(argv, timeout=1800, check=False)
    except ToolCancelled as exc:
        with transaction(settings) as conn:
            finish_run(conn, run_id, "cancelled", {}, str(exc)[:1000])
        raise
    if result.exit_code != 0:
        with transaction(settings) as conn:
            evidence_id = register_evidence(conn, result.evidence)
            attach_run_evidence(conn, run_id, evidence_id)
            finish_run(conn, run_id, "failed", {}, f"katana exit {result.exit_code}")
        raise ToolError(result)
    rows = parse_jsonl(result.stdout)
    stats = {
        "rows": len(rows),
        "accepted": 0,
        "new_endpoints": 0,
        "high_value_events": 0,
        "budget_units": reservation["units"],
    }
    interesting: dict[str, set[str]] = {"graphql": set(), "openapi": set(), "sensitive": set()}
    with transaction(settings) as conn:
        evidence_id = register_evidence(conn, result.evidence)
        attach_run_evidence(conn, run_id, evidence_id)
        for row in rows[: config.limits.max_urls_per_origin]:
            item = _endpoint_from_row(row)
            if not item:
                continue
            url, method = item
            if not url_decision(config, url, Capability.CRAWL).allowed:
                continue
            parsed = urlsplit(url)
            path = parsed.path or "/"
            parameters = sorted(
                {key for key, _value in parse_qsl(parsed.query, keep_blank_values=True)}
            )
            canonical = urlunsplit(
                (parsed.scheme.lower(), parsed.netloc.lower(), path, "&".join(parameters), "")
            )
            canonical_key = hashlib.sha256(f"{method}|{canonical}".encode()).hexdigest()
            _endpoint_id, is_new = upsert_endpoint(
                conn,
                program_id=job["program_id"],
                web_asset_id=web["id"],
                canonical_key=canonical_key,
                path=path[:4000],
                method=method,
                parameter_names=parameters,
            )
            stats["accepted"] += 1
            stats["new_endpoints"] += int(is_new)
            if is_new:
                lowered = path.lower()
                if any(marker in lowered for marker in ("/graphql", "/graphiql")):
                    interesting["graphql"].add(canonical)
                if any(marker in lowered for marker in ("swagger", "openapi")):
                    interesting["openapi"].add(canonical)
                if any(
                    marker in lowered
                    for marker in ("/.git", "/.env", "/actuator", "/debug", "/admin")
                ):
                    interesting["sensitive"].add(canonical)
        discovered_groups = {key: sorted(value) for key, value in interesting.items() if value}
        if discovered_groups:
            components = {
                **_inherited_change_components(job),
                **_context_components(web["hostname"], web.get("technologies")),
            }
            if "graphql" in discovered_groups:
                components["new_graphql_endpoint"] = 20
            if "openapi" in discovered_groups:
                components["new_openapi_endpoint"] = 20
            if "sensitive" in discovered_groups:
                components["new_sensitive_endpoint"] = 20
            fingerprint = hashlib.sha256(
                json.dumps(discovered_groups, sort_keys=True, separators=(",", ":")).encode()
            ).hexdigest()
            event_id = create_change_event(
                conn,
                program_id=job["program_id"],
                subject_type="web_asset",
                subject_id=web["id"],
                kind="interesting_endpoints",
                previous=None,
                current={
                    "origin": origin,
                    "endpoints": discovered_groups,
                    "material_fingerprint": fingerprint,
                },
                score=max(0, min(100, sum(components.values()))),
                components=components,
            )
            stats["high_value_events"] += int(event_id is not None)
        finish_run(conn, run_id, "succeeded", stats)
    return stats


def process_screenshot(
    settings: Settings, runner: ToolRunner, versions, job, config: ProgramConfig, web
):
    origin = web["canonical_origin"]
    decision = url_decision(config, origin, Capability.SCREENSHOT)
    if not decision.allowed:
        raise BlockedScope(decision.reason)
    _assert_redirect_in_scope(
        config,
        origin,
        web.get("redirect_location"),
        Capability.SCREENSHOT,
    )
    _assert_origin_resolves_public(config, origin, Capability.SCREENSHOT)
    reservation = _reserve_stage_budget(
        settings, job, config, category="screenshot", units=SCREENSHOT_TRAFFIC_UNITS
    )
    with transaction(settings) as conn:
        run_id = start_run(conn, job, "screenshot", versions)
    with scanner_workspace("gowitness-") as output_path:
        output = str(output_path)
        argv = [
            GOWITNESS_BIN,
            "scan",
            "single",
            "--url",
            origin,
            "--screenshot-path",
            output,
            "--screenshot-format",
            "png",
            "--chrome-path",
            "/usr/bin/chromium",
            "--threads",
            "1",
            "--timeout",
            str(max(10, config.limits.timeout_seconds * 3)),
            "--write-none",
            "--log-scan-errors",
        ]
        for key, value in sorted(config.headers.items()):
            argv.extend(["--chrome-header", f"{key}: {value}"])
        try:
            result = runner.run(
                argv,
                timeout=180,
                check=False,
            )
        except ToolCancelled as exc:
            with transaction(settings) as conn:
                finish_run(conn, run_id, "cancelled", {}, str(exc)[:1000])
            raise
        controller_readable_directory(Path(output))
        screenshots = (
            list(Path(output).glob("*.png"))
            + list(Path(output).glob("*.jpg"))
            + list(Path(output).glob("*.jpeg"))
            + list(Path(output).glob("*.webp"))
        )
        with transaction(settings) as conn:
            tool_evidence_id = register_evidence(conn, result.evidence)
            attach_run_evidence(conn, run_id, tool_evidence_id)
            stored = 0
            for screenshot in screenshots[:2]:
                image_data = read_regular_file(screenshot, 20 * 1024 * 1024)
                if image_data is None:
                    continue
                evidence = runner.evidence.put_bytes(
                    image_data,
                    {
                        ".webp": "image/webp",
                        ".jpg": "image/jpeg",
                        ".jpeg": "image/jpeg",
                    }.get(screenshot.suffix, "image/png"),
                )
                register_evidence(conn, evidence, expires_days=90)
                stored += 1
            status = "succeeded" if result.exit_code == 0 and stored else "partial"
            finish_run(
                conn,
                run_id,
                status,
                {"screenshots": stored, "budget_units": reservation["units"]},
                None if stored else "no screenshot produced",
            )
        if result.exit_code != 0:
            raise ToolError(result)
    return {"screenshots": len(screenshots), "budget_units": reservation["units"]}


def _allowlist(path: Path) -> list[str]:
    if not path.exists():
        return []
    return [
        line.strip()
        for line in path.read_text(encoding="utf-8").splitlines()
        if line.strip() and not line.lstrip().startswith("#")
    ]


def _nuclei_argv(
    settings: Settings, config: ProgramConfig, origin: str, ids: list[str]
) -> list[str]:
    return [
        NUCLEI_BIN,
        "-u",
        origin,
        "-jsonl",
        "-or",
        "-ot",
        "-duc",
        "-dut",
        "-ni",
        "-dr",
        "-ept",
        "headless,code,javascript,file",
        "-id",
        ",".join(ids),
        "-t",
        str(settings.nuclei_templates),
        "-rl",
        str(max(1, int(config.limits.requests_per_second_per_host))),
        "-c",
        str(config.limits.concurrency_per_host),
        "-bs",
        str(config.limits.concurrency_per_host),
    ] + headers_argv(config)


def process_nuclei(
    settings: Settings, runner: ToolRunner, versions, job, config: ProgramConfig, web
):
    origin = web["canonical_origin"]
    decision = url_decision(config, origin, Capability.NUCLEI)
    if not decision.allowed:
        raise BlockedScope(decision.reason)
    _assert_origin_resolves_public(config, origin, Capability.NUCLEI)
    ids = _allowlist(settings.nuclei_allowlist)
    if not ids:
        return {"skipped": "empty_allowlist"}
    reservation = _reserve_stage_budget(
        settings,
        job,
        config,
        category="nuclei",
        units=config.limits.nuclei_request_units_per_origin,
    )
    with transaction(settings) as conn:
        run_id = start_run(conn, job, "nuclei_scan", versions)
    try:
        result = runner.run(_nuclei_argv(settings, config, origin, ids), timeout=1800, check=False)
    except ToolCancelled as exc:
        with transaction(settings) as conn:
            finish_run(conn, run_id, "cancelled", {}, str(exc)[:1000])
        raise
    rows = parse_jsonl(result.stdout)
    stats = {"results": len(rows), "new_findings": 0, "budget_units": reservation["units"]}
    with transaction(settings) as conn:
        evidence_id = register_evidence(conn, result.evidence)
        attach_run_evidence(conn, run_id, evidence_id)
        for row in rows:
            info_value = row.get("info")
            info = info_value if isinstance(info_value, dict) else {}
            rule_id = str(row.get("template-id") or row.get("template_id") or "unknown")
            matched = str(row.get("matched-at") or row.get("matched") or origin)
            if not url_decision(config, matched, Capability.NUCLEI).allowed:
                continue
            evidence_hash = hashlib.sha256(
                json.dumps(row, sort_keys=True, default=str).encode()
            ).hexdigest()
            finding_id, is_new = upsert_finding(
                conn,
                program_id=job["program_id"],
                web_asset_id=web["id"],
                run_id=run_id,
                detector="nuclei",
                rule_id=rule_id,
                severity=str(info.get("severity") or "unknown").lower(),
                title=str(info.get("name") or rule_id)[:1000],
                matched_at=matched,
                evidence_hash=evidence_hash,
                evidence_id=evidence_id,
                metadata={"matcher": row.get("matcher-name"), "type": row.get("type")},
            )
            stats["new_findings"] += int(is_new)
            if is_new:
                dedupe = hashlib.sha256(
                    f"validate|{finding_id}|{evidence_hash}".encode()
                ).hexdigest()
                enqueue_job(
                    conn,
                    program_id=job["program_id"],
                    revision_id=job["revision_id"],
                    stage="validate_finding",
                    subject_type="finding",
                    subject_id=finding_id,
                    reason="confirm_new_nuclei_finding",
                    dedupe_key=dedupe,
                    payload={"web_asset_id": str(web["id"]), "rule_id": rule_id},
                    priority=80,
                    not_before=datetime.now(UTC)
                    + timedelta(minutes=config.schedule.change_confirmation_minutes),
                )
        finish_run(conn, run_id, "succeeded" if result.exit_code == 0 else "partial", stats)
    if result.exit_code != 0:
        raise ToolError(result)
    return stats


def process_validate_finding(
    settings: Settings,
    runner: ToolRunner,
    versions: dict[str, str],
    job,
    config: ProgramConfig,
):
    with transaction(settings) as conn:
        finding = get_finding_context(conn, job["program_id"], job["subject_id"])
    if not finding or finding["detector"] != "nuclei":
        raise BlockedPolicy("nuclei_finding_missing")
    origin = finding["canonical_origin"]
    if not url_decision(config, origin, Capability.NUCLEI).allowed:
        raise BlockedScope("finding_origin_outside_scope")
    _assert_origin_resolves_public(config, origin, Capability.NUCLEI)
    rule_id = str(finding["rule_id"])
    if rule_id not in _allowlist(settings.nuclei_allowlist):
        raise BlockedPolicy("finding_template_no_longer_allowlisted")

    reservation = _reserve_stage_budget(
        settings,
        job,
        config,
        category="nuclei_validation",
        units=config.limits.nuclei_request_units_per_origin,
    )

    with transaction(settings) as conn:
        run_id = start_run(conn, job, "finding_validation", versions)
    try:
        result = runner.run(
            _nuclei_argv(settings, config, origin, [rule_id]),
            timeout=1800,
            check=False,
        )
    except ToolCancelled as exc:
        with transaction(settings) as conn:
            finish_run(conn, run_id, "cancelled", {}, str(exc)[:1000])
        raise
    if result.exit_code != 0:
        with transaction(settings) as conn:
            evidence_id = register_evidence(conn, result.evidence)
            attach_run_evidence(conn, run_id, evidence_id)
            finish_run(conn, run_id, "failed", {}, f"nuclei exit {result.exit_code}")
        raise ToolError(result)

    matches: list[dict[str, Any]] = []
    for row in parse_jsonl(result.stdout):
        candidate_rule = str(row.get("template-id") or row.get("template_id") or "")
        matched = str(row.get("matched-at") or row.get("matched") or origin)
        if candidate_rule == rule_id and url_decision(config, matched, Capability.NUCLEI).allowed:
            matches.append(row)

    reproduced = bool(matches)
    validation_hash = hashlib.sha256(
        json.dumps(matches, sort_keys=True, default=str).encode()
    ).hexdigest()
    stats = {
        "reproduced": reproduced,
        "matches": len(matches),
        "rule_id": rule_id,
        "budget_units": reservation["units"],
    }
    with transaction(settings) as conn:
        evidence_id = register_evidence(conn, result.evidence)
        attach_run_evidence(conn, run_id, evidence_id)
        if reproduced:
            occurrence_key = hashlib.sha256(
                f"{run_id}|{finding['finding_key']}|{validation_hash}".encode()
            ).hexdigest()
            conn.execute(
                """
                INSERT INTO finding_occurrences
                  (program_id, finding_id, run_id, occurrence_key, evidence_hash,
                   evidence_id, reproducible, validation_notes, metadata)
                VALUES (%s, %s, %s, %s, %s, %s, true,
                        'automatic deterministic replay', '{}'::jsonb)
                ON CONFLICT (finding_id, occurrence_key) DO NOTHING
                """,
                (
                    job["program_id"],
                    finding["id"],
                    run_id,
                    occurrence_key,
                    validation_hash,
                    evidence_id,
                ),
            )
            conn.execute(
                """
                UPDATE findings
                   SET status = 'verified', confidence = 0.900, last_seen = now(),
                       current_evidence_hash = %s
                 WHERE id = %s
                """,
                (validation_hash, finding["id"]),
            )
            severity_points = {"medium": 10, "high": 30, "critical": 50}
            components = {
                "finding_reproduced": 20,
                f"nuclei_{finding['severity']}": severity_points.get(str(finding["severity"]), 0),
                **_context_components(finding["hostname"], finding.get("technologies")),
            }
            components = {key: value for key, value in components.items() if value}
            create_change_event(
                conn,
                program_id=job["program_id"],
                subject_type="finding",
                subject_id=finding["id"],
                kind="verified_finding",
                previous=None,
                current={
                    "origin": origin,
                    "rule_id": rule_id,
                    "severity": str(finding["severity"]),
                    "title": finding["title"],
                    "reproduced": True,
                    "material_fingerprint": validation_hash,
                },
                score=max(0, min(100, sum(components.values()))),
                components=components,
            )
        else:
            conn.execute(
                "UPDATE findings SET status = 'rejected', confidence = 0.100 WHERE id = %s",
                (finding["id"],),
            )
        finish_run(conn, run_id, "succeeded", stats)
    return stats


def process_job(settings: Settings, runner: ToolRunner, versions: dict[str, str], job):
    config = _find_program(settings, job["program_slug"])
    if not config.enabled:
        raise BlockedPolicy("program_disabled")
    if config.sha256() != job["config_sha256"]:
        raise BlockedPolicy("stale_program_revision")
    if job["stage"] == "passive_discovery":
        return process_passive(settings, runner, versions, job, config)
    if job["stage"] == "validate_finding":
        return process_validate_finding(settings, runner, versions, job, config)
    with transaction(settings) as conn:
        web = get_web_asset(conn, job["program_id"], job["subject_id"])
    if not web:
        raise BlockedPolicy("web_asset_missing")
    if job["stage"] == "crawl":
        return process_crawl(settings, runner, versions, job, config, web)
    if job["stage"] == "screenshot":
        return process_screenshot(settings, runner, versions, job, config, web)
    if job["stage"] == "nuclei_scan":
        return process_nuclei(settings, runner, versions, job, config, web)
    raise BlockedPolicy(f"unsupported_stage:{job['stage']}")
