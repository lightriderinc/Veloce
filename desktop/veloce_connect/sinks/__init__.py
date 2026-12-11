"""Delivery targets. Each sink has test() and push()."""

from __future__ import annotations

from dataclasses import dataclass, field
from typing import Any, Dict, List, Optional


@dataclass
class PushResult:
    sink: str
    ok: bool
    records: int = 0
    batches: int = 0
    detail: str = ""
    files: List[str] = field(default_factory=list)

    def to_dict(self) -> Dict[str, Any]:
        return {
            "sink": self.sink,
            "ok": self.ok,
            "records": self.records,
            "batches": self.batches,
            "detail": self.detail,
            "files": self.files,
        }


def batched(serialized, max_bytes: int, max_items: Optional[int] = None):
    """Group already-serialized records (bytes) into batches under max_bytes."""
    batch: List[bytes] = []
    size = 0
    for item in serialized:
        if len(item) > max_bytes:
            raise ValueError(f"one record is {len(item)} bytes, over the {max_bytes}-byte batch limit")
        if batch and (size + len(item) > max_bytes or (max_items and len(batch) >= max_items)):
            yield batch
            batch, size = [], 0
        batch.append(item)
        size += len(item)
    if batch:
        yield batch
