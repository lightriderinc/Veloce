"""SonarQube / SonarQube Cloud: generic external issue report.

SonarQube has no push API for third-party issues. It imports a JSON report
during an analysis, named by sonar.externalIssuesReportPaths. This sink
writes that report for one project directory: every quantum-vulnerable
finding inside the project becomes a SECURITY issue on the exact file and
line, with the PQC replacement in the message.

    qsearch auto --no-system --root <project> --out <report>
    veloce-connect sonar --report <report> --project-dir <project>
    sonar-scanner -Dsonar.externalIssuesReportPaths=veloce-sonar-issues.json

The report uses the 10.3+ format (rules array with impacts) and also
carries type and severity for instances in Standard Experience mode.
"""

from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any, Dict, List, Optional

from ..model import CLASS_QV, CLASS_READY, Run
from . import PushResult

ENGINE_ID = "veloce-qsearch"
REPORT_NAME = "veloce-sonar-issues.json"

_SEVERITY = {  # priority -> (legacy severity, impact severity, effort minutes)
    "P1": ("CRITICAL", "HIGH", 60),
    "P2": ("MAJOR", "MEDIUM", 30),
    "P3": ("MINOR", "LOW", 15),
}


def _norm(path: str) -> str:
    return path.replace("\\", "/")


def relative_path(location: str, project_dir: str) -> Optional[str]:
    """Path of location relative to project_dir, or None when outside it."""
    loc, root = _norm(location), _norm(project_dir).rstrip("/")
    windows = len(root) > 1 and root[1] == ":"
    cmp_loc, cmp_root = (loc.lower(), root.lower()) if windows else (loc, root)
    if not cmp_loc.startswith(cmp_root + "/"):
        return None
    return loc[len(root) + 1 :]


def _rule_id(algorithm: str, classification: str) -> str:
    slug = "".join(ch if ch.isalnum() else "-" for ch in algorithm.lower()).strip("-")
    prefix = "pqc-ready" if classification == CLASS_READY else "quantum-vulnerable"
    return f"{prefix}.{slug}"


def build_report(run: Run, project_dir: str, include_pqc_ready: bool = False) -> Dict[str, Any]:
    rules: Dict[str, Dict[str, Any]] = {}
    issues: List[Dict[str, Any]] = []
    wanted = {CLASS_QV, CLASS_READY} if include_pqc_ready else {CLASS_QV}
    for f in run.findings:
        if f.classification not in wanted:
            continue
        rel = relative_path(f.location, project_dir)
        if rel is None:
            continue
        rid = _rule_id(f.algorithm, f.classification)
        if f.classification == CLASS_READY:
            legacy, impact, effort = "INFO", "LOW", 0
        else:
            legacy, impact, effort = _SEVERITY.get(f.priority, ("MINOR", "LOW", 15))
        if rid not in rules:
            if f.classification == CLASS_READY:
                name = f"Post-quantum cryptography in use: {f.algorithm}"
                description = f"{f.algorithm} is quantum-resistant. Reported so PQC adoption can be tracked."
            else:
                name = f"Quantum-vulnerable cryptography: {f.algorithm}"
                description = (
                    f"{f.algorithm} can be broken by a cryptographically relevant quantum computer. "
                    + (f"Migrate to {f.target}. " if f.target else "")
                    + "Reported by Lightrider Veloce qSearch."
                )
            rules[rid] = {
                "id": rid,
                "name": name,
                "description": description,
                "engineId": ENGINE_ID,
                "cleanCodeAttribute": "TRUSTWORTHY",
                "type": "VULNERABILITY",
                "severity": legacy,
                "impacts": [{"softwareQuality": "SECURITY", "severity": impact}],
            }
        message = f"{f.algorithm} ({f.service})"
        if f.target and f.classification == CLASS_QV:
            message += f": migrate to {f.target}"
        if f.priority in _SEVERITY:
            message += f" [{f.priority}]"
        location: Dict[str, Any] = {"message": message[:1000], "filePath": rel}
        if f.line:
            location["textRange"] = {"startLine": f.line}
        issues.append({"ruleId": rid, "effortMinutes": effort, "primaryLocation": location})
    return {"rules": sorted(rules.values(), key=lambda r: r["id"]), "issues": issues}


class SonarQubeSink:
    name = "sonarqube"

    def __init__(self, project_dir: str, output: Optional[str] = None, include_pqc_ready: bool = False):
        if not project_dir:
            raise ValueError("sonarqube.project_dir is required (the directory sonar-scanner analyses)")
        self.project_dir = project_dir
        self.output = output or os.path.join(project_dir, REPORT_NAME)
        self.include_pqc_ready = include_pqc_ready

    def test(self) -> PushResult:
        ok = Path(self.project_dir).is_dir()
        return PushResult(self.name, ok, detail=f"project directory {'found' if ok else 'not found'}: {self.project_dir}")

    def push(self, run: Run) -> PushResult:
        report = build_report(run, self.project_dir, self.include_pqc_ready)
        out = Path(self.output)
        out.parent.mkdir(parents=True, exist_ok=True)
        tmp = out.with_name(f".{out.name}.tmp")
        tmp.write_text(json.dumps(report, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
        os.replace(tmp, out)
        detail = (
            f"{len(report['issues'])} issue(s), {len(report['rules'])} rule(s). Run sonar-scanner with "
            f"-Dsonar.externalIssuesReportPaths={out.name}"
        )
        if not report["issues"]:
            detail = "no quantum-vulnerable findings inside the project directory; " + detail
        return PushResult(self.name, True, len(report["issues"]), 1, detail, [str(out)])
