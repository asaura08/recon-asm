from __future__ import annotations

from pathlib import Path

import pytest

from recon_asm.evidence import EvidenceStore
from recon_asm.tools import ToolCancelled, ToolRunner


def test_cancelled_job_cannot_start_another_scanner(tmp_path: Path) -> None:
    evidence_root = tmp_path / "evidence"
    runner = ToolRunner(EvidenceStore(evidence_root))

    runner.cancel_current()

    with pytest.raises(ToolCancelled, match="before tool execution"):
        runner.run(["/bin/true"])
    assert list(evidence_root.rglob("*.gz")) == []
