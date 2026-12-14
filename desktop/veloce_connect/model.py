"""Load a qSearch output directory into a normalized, filtered run.

qSearch writes findings.json (canonical), evaluation.json (1.3.0+) and
cbom.cdx.json. This module reads them, removes findings that come from
earlier qSearch reports on the same disk (a scan of C:\\ otherwise counts
its own previous output), gives every finding a stable ID so runs can be
compared, and recomputes the summary from what is left.
"""

from __future__ import annotations

import hashlib
import json
import ntpath
import posixpath
import re
import socket
from dataclasses import dataclass, field
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence, Tuple

# File names qSearch writes into every report directory.
REPORT_FILE_NAMES = frozenset(
    {
        "findings.json",
        "findings.csv",
        "cbom.cdx.json",
        "tls-check.json",
        "network-discovery.json",
        "signature-check.json",
        "m2302-inventory.json",
        "evaluation.json",
        "executive-summary.txt",
        "workbook-discovery-findings.csv",
        "workbook-scanning-log.csv",
        "qsearch-run.log",
        # Files Veloce Desktop writes next to them.
        "cbom.qsearch.cdx.json",
        "scan-summary.txt",
        "changes.json",
        "cbom.enriched.cdx.json",
        "veloce-sonar-issues.json",
        "summary.json",
        "diff.json",
        "index.json",
    }
)
# A directory holding at least this many report file names is a report
# directory, so every finding inside it is excluded.
REPORT_DIR_THRESHOLD = 3
MAX_ASSET_LOCATIONS = 64

# Files Veloce Connect writes into places that may be scanned (the SonarQube
# report sits in the project; CBOM exports may sit on a scanned drive). They
# name algorithms, so a scan would count them as findings.
OWN_OUTPUT_FILES = frozenset({"veloce-sonar-issues.json"})
OWN_OUTPUT_PREFIXES = ("veloce-cbom-",)

CLASS_QV = "quantum-vulnerable"
CLASS_READY = "pqc-ready"
CLASS_CONTEXT = "context"
# AES, SHA-2, SHA-3, HMAC, key derivation (qSearch 1.6.0): listed for a full
# inventory, never counted as risk or in the readiness percentage.
CLASS_SAFE = "quantum-safe"
PRIORITY_ORDER = {"P1": 1, "P2": 2, "P3": 3, "none": 9, "": 9}
RISK_ORDER = {"high": 1, "medium": 2, "low": 3, "info": 4, "": 9}


def _split_path(path: str):
    """Split a Windows or POSIX path into (parent, name)."""
    if "\\" in path or (len(path) > 1 and path[1] == ":"):
        return ntpath.split(path)
    return posixpath.split(path)


def _norm_dir(path: str) -> str:
    p = path.replace("\\", "/").rstrip("/").lower()
    return p


@dataclass(frozen=True)
class Finding:
    fid: str
    asset: str
    algorithm: str
    service: str
    classification: str
    risk: str
    priority: str
    target: str
    evidence: str
    location: str
    line: Optional[int]
    detail: str
    provenance: str
    confidence: str
    collector: str
    last_observed_unix: int

    def to_dict(self) -> Dict[str, Any]:
        return {
            "finding_id": self.fid,
            "asset": self.asset,
            "algorithm": self.algorithm,
            "service": self.service,
            "classification": self.classification,
            "risk": self.risk,
            "priority": self.priority,
            "target": self.target,
            "location": self.location,
            "line": self.line,
            "detail": self.detail,
            "provenance": self.provenance,
            "confidence": self.confidence,
            "collector": self.collector,
            "last_observed_unix": self.last_observed_unix,
        }


_PID = re.compile(r"\s*\(?\bpid[ :=]*\d+\)?|(?<=/proc/)\d+(?=/)", re.IGNORECASE)


# 2: a finding in a source file is identified by the text of its line, not
# by the line number, so code that only moved is not "new".
ID_SCHEME = 2


def finding_id(raw: Dict[str, Any], occurrence: Optional[int] = None) -> str:
    """Stable ID: the same finding in two runs gets the same ID. Process
    findings carry a PID that changes every run; it is not part of the ID.
    With `occurrence` (the n-th identical line of a file) the line number
    is left out and the line's text stands in for it."""
    if occurrence is None:
        parts = [_PID.sub("", str(raw.get(k, "")))
                 for k in ("asset", "algorithm", "cryptographic_service", "source_of_evidence")]
    else:
        parts = [str(raw.get(k, "")) for k in ("asset", "algorithm", "cryptographic_service")]
        parts += [_line_text(raw), str(occurrence)]
    return hashlib.sha256("\x1f".join(parts).encode("utf-8")).hexdigest()[:20]


def _line_text(raw: Dict[str, Any]) -> str:
    """The source line as qSearch quoted it, without the pattern label."""
    detail = str(raw.get("detail", ""))
    _, sep, rest = detail.partition(": ")
    return " ".join((rest if sep else detail).split())


def _parse_location(asset: str, evidence: str):
    """Return (location, line). Source findings carry 'path:line'."""
    head, sep, tail = evidence.rpartition(":")
    # Only "path:line"; never "sha256:<hex>" or "registry value ..." evidence.
    if sep and tail.isdigit() and len(tail) <= 9 and ("/" in head or "\\" in head):
        return head, int(tail)
    return asset, None


def _to_finding(raw: Dict[str, Any], fid: Optional[str] = None) -> Finding:
    asset = str(raw.get("asset", ""))
    evidence = str(raw.get("source_of_evidence", ""))
    location, line = _parse_location(asset, evidence)
    return Finding(
        fid=fid or finding_id(raw),
        asset=asset,
        algorithm=str(raw.get("algorithm", "")),
        service=str(raw.get("cryptographic_service", "")),
        classification=str(raw.get("classification", CLASS_CONTEXT)),
        risk=str(raw.get("risk", "")),
        priority=str(raw.get("priority", "none") or "none"),
        target=str(raw.get("target", "") or ""),
        evidence=evidence,
        location=location,
        line=line,
        detail=str(raw.get("detail", "")),
        provenance=str(raw.get("provenance", "")),
        confidence=str(raw.get("confidence", "")),
        collector=str(raw.get("collector", "")),
        last_observed_unix=int(raw.get("last_observed_unix", 0) or 0),
    )


@dataclass
class Run:
    scan_id: str
    host: str
    generated_unix: int
    tool_version: str
    scan_root: str
    mode: str
    files_scanned: int
    findings: List[Finding]
    assets: List[Dict[str, Any]]
    cbom: Optional[Dict[str, Any]]
    source_dir: Path
    excluded_report_findings: int = 0
    excluded_report_dirs: List[str] = field(default_factory=list)
    # Algorithm names qSearch found only in comments or documentation. They
    # are not uses: kept out of counts, assets, the CBOM and the changes.
    mentions: List[Finding] = field(default_factory=list)

    @property
    def counts(self) -> Dict[str, int]:
        c = {"total": len(self.findings), CLASS_QV: 0, CLASS_READY: 0, CLASS_SAFE: 0, CLASS_CONTEXT: 0,
             "high_risk": 0, "P1": 0, "P2": 0, "P3": 0}
        for f in self.findings:
            if f.classification in c:
                c[f.classification] += 1
            if f.risk == "high":
                c["high_risk"] += 1
            if f.priority in ("P1", "P2", "P3"):
                c[f.priority] += 1
        return c

    @property
    def readiness_percent(self) -> int:
        c = self.counts
        denominator = c[CLASS_QV] + c[CLASS_READY]
        # Rounded half up, the way qSearch's evaluation.json rounds it.
        return int(100 * c[CLASS_READY] / denominator + 0.5) if denominator else 0

    def summary(self) -> Dict[str, Any]:
        c = self.counts
        return {
            "scan_id": self.scan_id,
            "host": self.host,
            "generated_unix": self.generated_unix,
            "tool": "qSearch",
            "tool_version": self.tool_version,
            "scan_root": self.scan_root,
            "mode": self.mode,
            "files_scanned": self.files_scanned,
            "findings_total": c["total"],
            "quantum_vulnerable": c[CLASS_QV],
            "pqc_ready": c[CLASS_READY],
            "quantum_safe": c[CLASS_SAFE],
            "context": c[CLASS_CONTEXT],
            "high_risk": c["high_risk"],
            "priority_p1": c["P1"],
            "priority_p2": c["P2"],
            "priority_p3": c["P3"],
            "readiness_percent": self.readiness_percent,
            "asset_count": len(self.assets),
            "excluded_report_findings": self.excluded_report_findings,
            "mentions": len(self.mentions),
            "id_scheme": ID_SCHEME,
        }


def detect_report_dirs(raw_findings: Sequence[Dict[str, Any]]) -> List[str]:
    """Directories that look like earlier qSearch output directories."""
    names_by_dir: Dict[str, set] = {}
    for raw in raw_findings:
        parent, name = _split_path(str(raw.get("asset", "")))
        if name.lower() in REPORT_FILE_NAMES:
            names_by_dir.setdefault(_norm_dir(parent), set()).add(name.lower())
    return sorted(d for d, names in names_by_dir.items() if len(names) >= REPORT_DIR_THRESHOLD)


def _under(path: str, dirs: Iterable[str]) -> bool:
    p = _norm_dir(path)
    for d in dirs:
        if p == d or p.startswith(d + "/"):
            return True
    return False


CLASS_ORDER = {CLASS_QV: 0, CLASS_READY: 1, CLASS_CONTEXT: 2}


def build_assets(findings: Sequence[Finding], evaluation: Optional[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One asset per algorithm, the shape of evaluation.json assets."""
    known = {a.get("name"): a for a in (evaluation or {}).get("assets", []) if isinstance(a, dict)}
    grouped: Dict[str, List[Finding]] = {}
    for f in findings:
        # A blind spot ("coverage limitation") is reported apart, not an
        # asset, as in qSearch's evaluation.
        if f.service == "coverage limitation":
            continue
        grouped.setdefault(f.algorithm, []).append(f)
    assets = []
    for name, group in grouped.items():
        prior = known.get(name, {})
        priority = min((f.priority for f in group), key=lambda p: PRIORITY_ORDER.get(p, 9))
        risk = min((f.risk for f in group), key=lambda r: RISK_ORDER.get(r, 9))
        target = prior.get("target") or next((f.target for f in group if f.target), "")
        locations = []
        for f in group:
            loc = f"{f.location}:{f.line}" if f.line else f.location
            if loc not in locations:
                locations.append(loc)
            if len(locations) >= MAX_ASSET_LOCATIONS:
                break
        assets.append(
            {
                "name": name,
                "asset_type": prior.get("asset_type", "algorithm"),
                "classification": min((f.classification for f in group),
                                      key=lambda c: CLASS_ORDER.get(c, 9)),
                "risk": risk,
                "priority": priority,
                "target": target,
                "occurrences": len(group),
                "services": sorted({f.service for f in group if f.service}),
                "collectors": sorted({f.collector for f in group if f.collector}),
                "locations": locations,
            }
        )
    assets.sort(key=lambda a: (PRIORITY_ORDER.get(a["priority"], 9), -a["occurrences"], a["name"]))
    return assets


def _read_json(path: Path) -> Optional[Dict[str, Any]]:
    try:
        with path.open("r", encoding="utf-8") as handle:
            return json.load(handle)
    except FileNotFoundError:
        return None


def load_run(
    report_dir: Path,
    exclude_dirs: Sequence[str] = (),
    host: Optional[str] = None,
    drop_report_dirs: bool = True,
) -> Run:
    """Read a qSearch output directory. Raises FileNotFoundError or ValueError."""
    report_dir = Path(report_dir)
    doc = _read_json(report_dir / "findings.json")
    if doc is None:
        raise FileNotFoundError(f"{report_dir} has no findings.json (not a qSearch report)")
    if not isinstance(doc, dict) or not isinstance(doc.get("findings"), list):
        raise ValueError(f"{report_dir / 'findings.json'} is not a qSearch findings document")
    evaluation = _read_json(report_dir / "evaluation.json")
    cbom = _read_json(report_dir / "cbom.cdx.json")
    raw = [r for r in doc["findings"] if isinstance(r, dict)]

    excluded_dirs = [_norm_dir(d) for d in exclude_dirs if d]
    detected = detect_report_dirs(raw) if drop_report_dirs else []
    all_excluded = sorted(set(excluded_dirs) | set(detected))

    kept: List[Finding] = []
    mentions: List[Finding] = []
    dropped = 0
    seen = set()
    occurrences: Dict[Tuple[str, ...], int] = {}
    seen_exact = set()
    for r in raw:
        parent, name = _split_path(str(r.get("asset", "")))
        lname = name.lower()
        if (all_excluded and _under(parent, all_excluded)) or lname in OWN_OUTPUT_FILES or (
            lname.startswith(OWN_OUTPUT_PREFIXES) and lname.endswith(".cdx.json")
        ):
            dropped += 1
            continue
        exact = finding_id(r)  # the same record twice is one finding
        if exact in seen_exact:
            continue
        seen_exact.add(exact)
        fid = None
        if r.get("collector") == "source" and _parse_location(
                str(r.get("asset", "")), str(r.get("source_of_evidence", "")))[1] is not None:
            key = (str(r.get("asset", "")), str(r.get("algorithm", "")),
                   str(r.get("cryptographic_service", "")), _line_text(r))
            occurrences[key] = occurrences.get(key, 0) + 1
            fid = finding_id(r, occurrences[key])
        f = _to_finding(r, fid)
        if f.fid in seen:
            continue
        seen.add(f.fid)
        (mentions if f.provenance.startswith("mentioned") else kept).append(f)

    generated = int(doc.get("generated_unix") or (evaluation or {}).get("generated_unix") or 0)
    host = host or socket.gethostname()
    scan_id = f"{host.lower()}-{generated}"
    return Run(
        scan_id=scan_id,
        host=host,
        generated_unix=generated,
        tool_version=str(doc.get("tool_version", "")),
        scan_root=str(doc.get("scan_root", "")),
        mode=str(doc.get("mode", "")),
        files_scanned=int(doc.get("files_scanned", 0) or 0),
        findings=kept,
        assets=build_assets(kept, evaluation),
        cbom=cbom,
        source_dir=report_dir,
        excluded_report_findings=dropped,
        excluded_report_dirs=all_excluded,
        mentions=mentions,
    )
