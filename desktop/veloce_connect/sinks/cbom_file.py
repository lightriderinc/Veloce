"""CBOM file export: the AQtive Guard path, and any CBOM consumer that
imports files (AQtive Guard: Data sources > CBOM > upload).

Writes the enriched CycloneDX 1.6 CBOM to output_dir (a local folder or a
share the import side watches) as veloce-cbom-<host>-<UTC time>.cdx.json,
after a strict schema check when the validator is installed.
"""

from __future__ import annotations

import datetime as _dt
import json
import os
import re
from pathlib import Path
from typing import Any, Dict

from ..cbom import validate
from . import PushResult


class CbomFileSink:
    name = "cbom"

    def __init__(self, output_dir: str, require_valid: bool = True):
        if not output_dir:
            raise ValueError("cbom_export.output_dir is required")
        self.output_dir = Path(output_dir)
        self.require_valid = require_valid

    def test(self) -> PushResult:
        try:
            self.output_dir.mkdir(parents=True, exist_ok=True)
            probe = self.output_dir / ".veloce-write-test"
            probe.write_text("ok", encoding="utf-8")
            probe.unlink()
        except OSError as exc:
            return PushResult(self.name, False, detail=f"cannot write to {self.output_dir}: {exc}")
        state, detail = validate({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1})
        return PushResult(self.name, True, detail=f"{self.output_dir} writable; schema validator {state}")

    def push(self, cbom: Dict[str, Any], host: str, generated_unix: int) -> PushResult:
        state, detail = validate(cbom)
        if state == "invalid" and self.require_valid:
            return PushResult(self.name, False, detail=f"CBOM failed CycloneDX 1.6 validation, not exported: {detail}")
        stamp = _dt.datetime.fromtimestamp(generated_unix or 0, tz=_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_host = re.sub(r"[^A-Za-z0-9_-]+", "-", host).strip("-") or "host"
        self.output_dir.mkdir(parents=True, exist_ok=True)
        out = self.output_dir / f"veloce-cbom-{safe_host}-{stamp}.cdx.json"
        tmp = out.with_name(f".{out.name}.tmp")
        tmp.write_text(json.dumps(cbom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, out)
        return PushResult(self.name, True, len(cbom.get("components", [])), 1, f"schema {state}; {out.name}", [str(out)])
