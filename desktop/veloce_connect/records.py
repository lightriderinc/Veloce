"""The records every SIEM connector sends.

Four record types, all carrying scan_id and host so a SIEM can group by scan:

  scan     one per run: counts, readiness, what changed since last run
  asset    one per algorithm / library / protocol (the CBOM view)
  finding  one per finding (volume controlled by the findings mode)
  change   one per finding that appeared or disappeared since last run

Findings modes:
  changes     baseline run (or a run without history): actionable findings;
              later runs: change records only. Default: a whole-disk scan
              is ~18k actionable findings (~14 MB), a typical later run a
              few KB.
  actionable  quantum-vulnerable and PQC-ready findings on every run
  all         every finding, including context (library usage, TLS imports)
  none        scan and asset records only
"""

from __future__ import annotations

import datetime as _dt
from typing import Any, Dict, Iterator, Optional

from .model import CLASS_QV, CLASS_READY, Run

FINDINGS_MODES = ("changes", "actionable", "all", "none")


def iso(ts: int) -> str:
    return _dt.datetime.fromtimestamp(int(ts or 0), tz=_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def build_records(run: Run, diff: Optional[Dict[str, Any]], findings_mode: str = "changes") -> Iterator[Dict[str, Any]]:
    if findings_mode not in FINDINGS_MODES:
        raise ValueError(f"findings mode must be one of {', '.join(FINDINGS_MODES)}")
    base = {"scan_id": run.scan_id, "host": run.host, "time": run.generated_unix}
    scan = {"record_type": "scan", **base, **run.summary()}
    if diff:
        scan.update(
            {
                "previous_scan_id": diff.get("previous_scan_id"),
                "baseline": diff.get("baseline", False),
                "new_findings": diff.get("new_findings", 0),
                "resolved_findings": diff.get("resolved_findings", 0),
                "new_algorithms": diff.get("new_algorithms", []),
                "removed_algorithms": diff.get("removed_algorithms", []),
                "readiness_delta": diff.get("readiness_delta", 0),
            }
        )
    yield scan

    for asset in run.assets:
        yield {
            "record_type": "asset",
            **base,
            "algorithm": asset["name"],
            "asset_type": asset.get("asset_type", "algorithm"),
            "classification": asset.get("classification", ""),
            "risk": asset.get("risk", ""),
            "priority": asset.get("priority", ""),
            "target": asset.get("target", ""),
            "occurrences": asset.get("occurrences", 0),
            "services": asset.get("services", []),
        }

    first_time = diff is None or bool(diff.get("baseline"))
    if findings_mode in ("actionable", "all") or (findings_mode == "changes" and first_time):
        for f in run.findings:
            if findings_mode != "all" and f.classification not in (CLASS_QV, CLASS_READY):
                continue
            yield {"record_type": "finding", **base, **f.to_dict()}

    # Change records are skipped for the first (baseline) run: everything is new.
    if diff and not diff.get("baseline") and findings_mode != "none":
        for change, items in (("new", diff.get("new", [])), ("resolved", diff.get("resolved", []))):
            for item in items:
                yield {"record_type": "change", **base, "change": change, **item}
