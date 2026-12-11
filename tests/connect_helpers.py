"""Helpers for the Veloce Connect engine tests: synthetic qSearch reports."""
import json
from pathlib import Path


def finding(asset, algorithm, cls="quantum-vulnerable", line=1, priority="P1", service="key establishment",
            target="ML-KEM-768", risk="high"):
    return {
        "asset": asset, "algorithm": algorithm, "cryptographic_service": service, "classification": cls,
        "risk": risk, "source_of_evidence": f"{asset}:{line}" if line else "sha256:" + "0" * 64,
        "detail": "test", "provenance": "statically detected", "confidence": "medium",
        "last_observed_unix": 1, "collector": "source", "priority": priority, "target": target,
    }


def write_report(directory: Path, findings, generated=1_800_000_000, root="C:\\\\"):
    directory.mkdir(parents=True, exist_ok=True)
    (directory / "findings.json").write_text(json.dumps({
        "format": "veloce-qsearch-findings/1", "tool": "qSearch", "tool_version": "1.3.0", "scan_root": root,
        "mode": "auto", "generated_unix": generated, "files_scanned": 10, "findings": findings,
    }))
    (directory / "cbom.cdx.json").write_text(json.dumps({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1}))
    return directory
