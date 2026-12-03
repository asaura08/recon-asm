from recon_asm.config import ProgramConfig
from recon_asm.scope import Capability, host_decision, ip_decision, url_decision


def program(**overrides):
    payload = {
        "program": "acme",
        "name": "Acme",
        "enabled": True,
        "scope": {"domains": ["acme.com", "*.acme.com"], "cidrs": []},
        "exclude": ["status.acme.com", "*.vendor.acme.com"],
        "features": {"port_scan": False},
    }
    payload.update(overrides)
    return ProgramConfig.model_validate(payload)


def test_deny_rules_take_precedence():
    cfg = program()
    assert not host_decision(cfg, "status.acme.com", Capability.ACTIVE_HTTP).allowed
    assert not host_decision(cfg, "x.vendor.acme.com", Capability.ACTIVE_HTTP).allowed


def test_wildcard_does_not_include_apex():
    cfg = program(scope={"domains": ["*.acme.com"], "cidrs": []})
    assert host_decision(cfg, "api.acme.com", Capability.PASSIVE).allowed
    assert not host_decision(cfg, "acme.com", Capability.PASSIVE).allowed


def test_lookalike_and_userinfo_urls_are_denied():
    cfg = program()
    assert not url_decision(cfg, "https://acme.com.evil.test/", Capability.CRAWL).allowed
    assert not url_decision(cfg, "https://acme.com@evil.test/", Capability.CRAWL).allowed


def test_private_and_metadata_ips_are_denied():
    cfg = program()
    for value in ("127.0.0.1", "10.0.0.1", "169.254.169.254", "::1", "fc00::1"):
        assert not ip_decision(cfg, value, Capability.ACTIVE_HTTP).allowed


def test_explicit_cidr_never_overrides_private_or_metadata_denies():
    cfg = program(
        scope={"domains": ["acme.com"], "cidrs": ["10.0.0.0/8", "169.254.0.0/16"]},
    )
    assert not ip_decision(cfg, "10.1.2.3", Capability.PORTSCAN).allowed
    assert not ip_decision(cfg, "169.254.169.254", Capability.PORTSCAN).allowed


def test_idna_and_case_normalization():
    cfg = program(scope={"domains": ["*.exämple.com"], "cidrs": []})
    assert host_decision(cfg, "API.XN--EXMPLE-CUA.COM.", Capability.PASSIVE).allowed
