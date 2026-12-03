from pathlib import Path

import pytest

from recon_asm.config import ProgramConfig
from recon_asm.evidence import StoredEvidence
from recon_asm.scope import Capability
from recon_asm.tools import ToolCancelled, ToolResult, ToolRunner
from recon_asm.worker import (
    BlockedScope,
    _assert_redirect_in_scope,
    _context_components,
    _discover_subfinder,
    _http_observation,
    _inherited_change_components,
    _passive_enumeration_roots,
    _score_web,
)


class _CancellingRunner(ToolRunner):
    def __init__(self, evidence: StoredEvidence) -> None:
        self.calls = 0
        self.stored_evidence = evidence

    def run(
        self,
        argv: list[str],
        *,
        stdin: bytes | None = None,
        timeout: int = 900,
        check: bool = True,
        env: dict[str, str] | None = None,
    ) -> ToolResult:
        del stdin, timeout, check, env
        self.calls += 1
        if self.calls == 2:
            raise ToolCancelled("cancelled")
        return ToolResult("subfinder", tuple(argv), 0, 0.0, b"", b"", self.stored_evidence)


def test_httpx_knowledgebase_and_time_are_normalized():
    observation = _http_observation(
        {
            "status_code": 200,
            "url": "https://example.com",
            "knowledgebase": {"PageType": "nonerror", "pHash": 0},
            "time": "515.25ms",
            "hash": {"body_sha256": "a" * 64},
        }
    )
    assert observation["page_type"] == "nonerror"
    assert observation["response_ms"] == 515
    assert observation["body_hash"] == "a" * 64


def test_nonerror_page_is_not_penalized():
    score, components = _score_web(
        "example.com",
        {"technologies": [], "headers": {"page-type": "nonerror"}},
        new_hostname=True,
        new_origin=True,
        changed=False,
    )
    assert score == 25
    assert "error_page" not in components


def test_body_hash_changes_material_fingerprint():
    first = _http_observation(
        {
            "status_code": 200,
            "url": "https://example.com",
            "title": "Stable title",
            "hash": {"body_sha256": "a" * 64},
            "content_length": 100,
        }
    )
    second = _http_observation(
        {
            "status_code": 200,
            "url": "https://example.com",
            "title": "Stable title",
            "hash": {"body_sha256": "b" * 64},
            "content_length": 100,
        }
    )

    assert first["material_fingerprint"] != second["material_fingerprint"]


def test_deep_scan_inherits_only_bounded_change_components():
    inherited = _inherited_change_components(
        {
            "payload": {
                "source_score_components": {
                    "new_hostname": 10,
                    "new_http_origin": 15,
                    "interesting_technology": 999,
                    "untrusted": 1000,
                }
            }
        }
    )

    assert inherited == {"new_hostname": 10, "new_http_origin": 15}

    components = {
        **inherited,
        **_context_components("api-beta.example.com", []),
        "new_graphql_endpoint": 20,
        "new_openapi_endpoint": 20,
    }
    assert sum(components.values()) == 80


def test_active_redirects_must_remain_in_program_scope():
    config = ProgramConfig.model_validate(
        {
            "program": "acme",
            "name": "Acme",
            "enabled": True,
            "scope": {"domains": ["*.acme.example"], "cidrs": []},
            "features": {"port_scan": False},
        }
    )

    _assert_redirect_in_scope(
        config,
        "https://app.acme.example",
        "/login",
        Capability.SCREENSHOT,
    )
    with pytest.raises(BlockedScope, match="redirect_outside_domain_scope"):
        _assert_redirect_in_scope(
            config,
            "https://app.acme.example",
            "https://third-party.example/login",
            Capability.SCREENSHOT,
        )


def test_passive_evidence_is_emitted_before_a_later_tool_is_cancelled() -> None:
    config = ProgramConfig.model_validate(
        {
            "program": "acme",
            "name": "Acme",
            "enabled": True,
            "scope": {"domains": ["*.one.example", "*.two.example"], "cidrs": []},
        }
    )
    evidence = StoredEvidence(
        sha256="a" * 64,
        path=Path("aa/aa/evidence.gz"),
        size=1,
        content_type="application/vnd.recon-asm.tool-output",
    )
    emitted: list[StoredEvidence] = []

    with pytest.raises(ToolCancelled, match="cancelled"):
        _discover_subfinder(config, _CancellingRunner(evidence), emitted.append)

    assert emitted == [evidence]


def test_passive_enumeration_only_uses_wildcard_scope() -> None:
    config = ProgramConfig.model_validate(
        {
            "program": "acme",
            "name": "Acme",
            "enabled": True,
            "scope": {
                "domains": ["api.acme.example", "*.services.acme.example"],
                "cidrs": [],
            },
        }
    )

    assert _passive_enumeration_roots(config) == ["services.acme.example"]
