from __future__ import annotations

import gzip
import hashlib
import json
from collections.abc import Iterable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

EVIDENCE_DIRECTORY_MODE = 0o770
EVIDENCE_FILE_MODE = 0o660


@dataclass(frozen=True)
class StoredEvidence:
    sha256: str
    path: Path
    size: int
    content_type: str


class EvidenceStore:
    def __init__(self, root: Path):
        self.root = root
        self.root.mkdir(parents=True, exist_ok=True, mode=EVIDENCE_DIRECTORY_MODE)
        self.root.chmod(EVIDENCE_DIRECTORY_MODE)

    def put_bytes(
        self, data: bytes, content_type: str = "application/octet-stream"
    ) -> StoredEvidence:
        digest = hashlib.sha256(data).hexdigest()
        relative = Path(digest[:2]) / digest[2:4] / f"{digest}.gz"
        destination = self.root / relative
        destination.parent.mkdir(
            parents=True,
            exist_ok=True,
            mode=EVIDENCE_DIRECTORY_MODE,
        )
        for directory in (destination.parent.parent, destination.parent):
            directory.chmod(EVIDENCE_DIRECTORY_MODE)
        if not destination.exists():
            temporary = destination.with_suffix(".tmp")
            with gzip.open(temporary, "wb", compresslevel=6) as handle:
                handle.write(data)
            temporary.chmod(EVIDENCE_FILE_MODE)
            temporary.replace(destination)
            destination.chmod(EVIDENCE_FILE_MODE)
        return StoredEvidence(digest, relative, len(data), content_type)

    def put_json(self, payload: Any) -> StoredEvidence:
        data = json.dumps(payload, sort_keys=True, separators=(",", ":"), default=str).encode()
        return self.put_bytes(data, "application/json")

    def put_jsonl(self, rows: Iterable[dict[str, Any]]) -> StoredEvidence:
        data = b"\n".join(
            json.dumps(row, sort_keys=True, separators=(",", ":"), default=str).encode()
            for row in rows
        )
        return self.put_bytes(data, "application/x-ndjson")
