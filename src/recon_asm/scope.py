from __future__ import annotations

import ipaddress
from dataclasses import dataclass
from enum import StrEnum
from urllib.parse import urlsplit

from .config import ProgramConfig


class Capability(StrEnum):
    PASSIVE = "passive"
    ACTIVE_HTTP = "active_http"
    CRAWL = "crawl"
    SCREENSHOT = "screenshot"
    NUCLEI = "nuclei"
    PORTSCAN = "portscan"


class ScopeDecision(StrEnum):
    ALLOW = "allow"
    DENY = "deny"


@dataclass(frozen=True)
class Decision:
    decision: ScopeDecision
    reason: str

    @property
    def allowed(self) -> bool:
        return self.decision is ScopeDecision.ALLOW


BLOCKED_NETWORKS = tuple(
    ipaddress.ip_network(network)
    for network in (
        "0.0.0.0/8",
        "10.0.0.0/8",
        "100.64.0.0/10",
        "127.0.0.0/8",
        "169.254.0.0/16",
        "172.16.0.0/12",
        "192.0.0.0/24",
        "192.0.2.0/24",
        "192.168.0.0/16",
        "198.18.0.0/15",
        "198.51.100.0/24",
        "203.0.113.0/24",
        "224.0.0.0/4",
        "240.0.0.0/4",
        "::/128",
        "::1/128",
        "fc00::/7",
        "fe80::/10",
        "ff00::/8",
        "2001:db8::/32",
    )
)


def normalize_hostname(value: str) -> str:
    host = value.strip().lower().rstrip(".")
    if not host or "/" in host or "@" in host or "\x00" in host:
        raise ValueError("invalid hostname")
    return host.encode("idna").decode("ascii")


def _domain_matches(host: str, rule: str) -> bool:
    if rule.startswith("*."):
        suffix = rule[1:]
        return host.endswith(suffix) and host != rule[2:]
    return host == rule


def host_decision(config: ProgramConfig, hostname: str, capability: Capability) -> Decision:
    try:
        host = normalize_hostname(hostname)
    except ValueError:
        return Decision(ScopeDecision.DENY, "invalid_hostname")
    if any(_domain_matches(host, rule) for rule in config.exclude):
        return Decision(ScopeDecision.DENY, "explicit_exclusion")
    if not any(_domain_matches(host, rule) for rule in config.scope.domains):
        return Decision(ScopeDecision.DENY, "outside_domain_scope")
    if capability is Capability.PORTSCAN:
        return Decision(ScopeDecision.DENY, "portscan_requires_explicit_ip_scope")
    feature = {
        Capability.PASSIVE: config.features.passive_recon,
        Capability.ACTIVE_HTTP: True,
        Capability.CRAWL: config.features.crawling,
        Capability.SCREENSHOT: config.features.screenshots,
        Capability.NUCLEI: config.features.nuclei,
    }[capability]
    return (
        Decision(ScopeDecision.ALLOW, "in_scope")
        if feature
        else Decision(ScopeDecision.DENY, "feature_disabled")
    )


def ip_decision(config: ProgramConfig, value: str, capability: Capability) -> Decision:
    try:
        address = ipaddress.ip_address(value)
    except ValueError:
        return Decision(ScopeDecision.DENY, "invalid_ip")
    explicit = any(address in ipaddress.ip_network(network) for network in config.scope.cidrs)
    if any(address in network for network in BLOCKED_NETWORKS):
        return Decision(ScopeDecision.DENY, "reserved_or_private_ip")
    if capability is Capability.PORTSCAN:
        if not config.features.port_scan:
            return Decision(ScopeDecision.DENY, "portscan_disabled")
        return (
            Decision(ScopeDecision.ALLOW, "explicit_ip_scope")
            if explicit
            else Decision(ScopeDecision.DENY, "no_explicit_ip_scope")
        )
    return Decision(ScopeDecision.ALLOW, "resolved_public_ip")


def url_decision(config: ProgramConfig, value: str, capability: Capability) -> Decision:
    try:
        parsed = urlsplit(value)
        if (
            parsed.scheme not in {"http", "https"}
            or not parsed.hostname
            or parsed.username
            or parsed.password
        ):
            return Decision(ScopeDecision.DENY, "invalid_http_url")
        return host_decision(config, parsed.hostname, capability)
    except (ValueError, UnicodeError):
        return Decision(ScopeDecision.DENY, "invalid_http_url")
