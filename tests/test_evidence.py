from __future__ import annotations

import stat
from pathlib import Path

from recon_asm.evidence import EvidenceStore


def _mode(path: Path) -> int:
    return stat.S_IMODE(path.stat().st_mode)


def test_evidence_is_private_to_the_controller_group(tmp_path: Path) -> None:
    root = tmp_path / "evidence"
    evidence = EvidenceStore(root).put_bytes(b"proof")
    stored = root / evidence.path

    assert _mode(root) == 0o770
    assert _mode(stored.parent.parent) == 0o770
    assert _mode(stored.parent) == 0o770
    assert _mode(stored) == 0o660
