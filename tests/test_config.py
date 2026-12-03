import pytest
from pydantic import ValidationError

from recon_asm.config import ProgramConfig


def test_unknown_keys_are_rejected():
    with pytest.raises(ValidationError):
        ProgramConfig.model_validate(
            {
                "program": "acme",
                "name": "Acme",
                "scope": {"domains": ["acme.com"]},
                "surprise": True,
            }
        )


def test_automated_port_scan_is_rejected_even_with_explicit_cidr():
    with pytest.raises(ValidationError):
        ProgramConfig.model_validate(
            {
                "program": "acme",
                "name": "Acme",
                "scope": {"domains": ["acme.com"], "cidrs": ["8.8.8.0/24"]},
                "features": {"port_scan": True},
            }
        )


def test_unsafe_headers_are_rejected():
    with pytest.raises(ValidationError):
        ProgramConfig.model_validate(
            {
                "program": "acme",
                "name": "Acme",
                "scope": {"domains": ["acme.com"]},
                "headers": {"X-Test": "ok\r\nHost: evil.test"},
            }
        )
