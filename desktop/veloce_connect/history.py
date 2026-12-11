"""Scan history and run-to-run comparison.

Layout under the state directory:

    runs/<scan_id>/summary.json        counts and readiness for the run
    runs/<scan_id>/assets.json         one record per algorithm
    runs/<scan_id>/index.json.gz       finding_id -> compact finding
    runs/<scan_id>/diff.json           what changed against the previous run
    runs/<scan_id>/cbom.enriched.cdx.json
    latest                             scan_id of the newest stored run
"""

from __future__ import annotations

import gzip
import json
import os
import shutil
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from .model import CLASS_QV, CLASS_READY, ID_SCHEME, Finding, Run
from .procs import pid_alive

MAX_LISTED_CHANGES = 500


def _write_json(path: Path, value: Any) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    tmp = path.with_name(f".{path.name}.{os.getpid()}.tmp")
    with tmp.open("w", encoding="utf-8") as handle:
        json.dump(value, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    os.replace(tmp, path)


def _compact(f: Finding) -> List[Any]:
    return [f.algorithm, f.classification, f.priority, f.location, f.line, f.service]


def _expand(fid: str, row: List[Any]) -> Dict[str, Any]:
    algorithm, classification, priority, location, line, service = (row + [None] * 6)[:6]
    return {
        "finding_id": fid,
        "algorithm": algorithm,
        "classification": classification,
        "priority": priority,
        "location": location,
        "line": line,
        "service": service,
    }


def lock_owner(path: Path) -> int:
    """PID written into a lock file, 0 when unknown."""
    try:
        return int(Path(path).read_text(encoding="utf-8").split()[0])
    except (OSError, ValueError, IndexError):
        return 0


class RunLock:
    """Stops two scans (the open app and a scheduled run) from overlapping.
    Stale after max_age_s."""

    def __init__(self, path: Path, max_age_s: int = 6 * 3600):
        self.path = Path(path)
        self.max_age_s = max_age_s
        self._held = False

    def __enter__(self) -> "RunLock":
        self.path.parent.mkdir(parents=True, exist_ok=True)
        for _ in range(2):
            try:
                fd = os.open(str(self.path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
                with os.fdopen(fd, "w") as handle:
                    handle.write(f"{os.getpid()} {int(time.time())}\n")
                self._held = True
                return self
            except FileExistsError:
                try:
                    age = time.time() - self.path.stat().st_mtime
                except FileNotFoundError:
                    continue
                owner = lock_owner(self.path)
                # A scan that was killed (app closed mid-scan, PC restarted)
                # leaves its lock behind: take it over once its owner is gone.
                if age > self.max_age_s or (owner and not pid_alive(owner)) or (not owner and age > 30):
                    self.path.unlink(missing_ok=True)
                    continue
                raise RuntimeError(
                    f"another qSearch scan is in progress (lock {self.path}, {int(age)}s old)"
                )
        raise RuntimeError(f"could not take the run lock {self.path}")

    def __exit__(self, *exc) -> None:
        if self._held:
            self.path.unlink(missing_ok=True)
            self._held = False


class History:
    def __init__(self, state_dir: Path, retention: int = 30):
        self.state_dir = Path(state_dir)
        self.runs_dir = self.state_dir / "runs"
        self.retention = max(2, int(retention))

    # -- reading -------------------------------------------------------
    def latest_id(self) -> Optional[str]:
        try:
            value = (self.state_dir / "latest").read_text(encoding="utf-8").strip()
        except FileNotFoundError:
            return None
        return value if value and (self.runs_dir / value).is_dir() else None

    def run_ids(self) -> List[str]:
        if not self.runs_dir.is_dir():
            return []
        items = []
        for d in self.runs_dir.iterdir():
            summary = d / "summary.json"
            if d.is_dir() and summary.is_file():
                try:
                    generated = json.loads(summary.read_text(encoding="utf-8")).get("generated_unix", 0)
                except (OSError, ValueError):
                    continue
                items.append((int(generated or 0), d.name))
        return [name for _, name in sorted(items)]

    def load_summary(self, scan_id: str) -> Dict[str, Any]:
        return json.loads((self.runs_dir / scan_id / "summary.json").read_text(encoding="utf-8"))

    def load_index(self, scan_id: str) -> Dict[str, List[Any]]:
        with gzip.open(self.runs_dir / scan_id / "index.json.gz", "rt", encoding="utf-8") as handle:
            return json.load(handle)

    def load_diff(self, scan_id: str) -> Optional[Dict[str, Any]]:
        path = self.runs_dir / scan_id / "diff.json"
        return json.loads(path.read_text(encoding="utf-8")) if path.is_file() else None

    def trend(self) -> List[Dict[str, Any]]:
        return [self.load_summary(s) for s in self.run_ids()]

    # -- writing -------------------------------------------------------
    def record(self, run: Run, enriched_cbom: Optional[Dict[str, Any]] = None,
               extra: Optional[Dict[str, Any]] = None,
               notes: Optional[Dict[str, Any]] = None) -> Dict[str, Any]:
        """Store the run, compare with the previous one, return the diff.
        `notes` are kept in the diff as given (for example a schedule gap)."""
        previous_id = self.latest_id()
        if previous_id == run.scan_id:
            # The same report pushed twice: keep the diff computed the first time.
            existing = self.load_diff(run.scan_id)
            if existing is not None:
                return existing
            previous_id = None
        previous_index = self.load_index(previous_id) if previous_id else None
        previous_summary = self.load_summary(previous_id) if previous_id else None
        diff = compute_diff(run, previous_id, previous_index, previous_summary)
        # qSearch itself changed between the two scans (another build): some
        # new or resolved findings come from its rules, not from the computer.
        before = (previous_summary or {}).get("scanner_sha256")
        now = (extra or {}).get("scanner_sha256")
        diff["scanner_changed"] = bool(before and now and before != now)
        for key, value in (notes or {}).items():
            if value is not None:
                diff[key] = value

        run_dir = self.runs_dir / run.scan_id
        run_dir.mkdir(parents=True, exist_ok=True)
        _write_json(run_dir / "summary.json", {**run.summary(), **(extra or {})})
        _write_json(run_dir / "assets.json", run.assets)
        tmp = run_dir / ".index.json.gz.tmp"
        with gzip.open(tmp, "wt", encoding="utf-8") as handle:
            json.dump({f.fid: _compact(f) for f in run.findings}, handle, separators=(",", ":"))
        os.replace(tmp, run_dir / "index.json.gz")
        _write_json(run_dir / "diff.json", diff)
        if enriched_cbom is not None:
            _write_json(run_dir / "cbom.enriched.cdx.json", enriched_cbom)
        (self.state_dir / "latest").write_text(run.scan_id + "\n", encoding="utf-8")
        self._prune()
        return diff

    def _prune(self) -> None:
        ids = self.run_ids()
        for old in ids[: max(0, len(ids) - self.retention)]:
            shutil.rmtree(self.runs_dir / old, ignore_errors=True)


def compute_diff(
    run: Run,
    previous_id: Optional[str],
    previous_index: Optional[Dict[str, List[Any]]],
    previous_summary: Optional[Dict[str, Any]],
) -> Dict[str, Any]:
    current = {f.fid: f for f in run.findings}
    summary = run.summary()
    diff: Dict[str, Any] = {
        "format": "veloce-connect-diff/1",
        "scan_id": run.scan_id,
        "previous_scan_id": previous_id,
        "generated_unix": run.generated_unix,
        "baseline": previous_index is None,
    }
    if previous_index is None:
        diff.update(
            {
                "new_findings": len(current),
                "resolved_findings": 0,
                "new_algorithms": sorted({f.algorithm for f in run.findings}),
                "removed_algorithms": [],
                "algorithm_changes": [],
                "readiness_percent": summary["readiness_percent"],
                "readiness_delta": 0,
                "new_by_classification": _by_class(run.findings),
                "new": [],
                "resolved": [],
                "truncated": False,
            }
        )
        return diff

    if int((previous_summary or {}).get("id_scheme", 1) or 1) == ID_SCHEME:
        new = [f for fid, f in current.items() if fid not in previous_index]
        resolved_ids = [fid for fid in previous_index if fid not in current]
    else:
        # The previous run used other finding IDs: match by what both
        # schemes record (algorithm, file, line, service), once.
        def key(row: List[Any]) -> Tuple[Any, ...]:
            return (row[0], row[3], row[4], row[5] if len(row) > 5 else None)
        before = {key(row) for row in previous_index.values()}
        after = {key(_compact(f)) for f in run.findings}
        new = [f for f in run.findings if key(_compact(f)) not in before]
        resolved_ids = [fid for fid, row in previous_index.items() if key(row) not in after]
    prev_counts: Dict[str, int] = {}
    for row in previous_index.values():
        prev_counts[row[0]] = prev_counts.get(row[0], 0) + 1
    cur_counts: Dict[str, int] = {}
    for f in run.findings:
        cur_counts[f.algorithm] = cur_counts.get(f.algorithm, 0) + 1
    changes = []
    for alg in sorted(set(prev_counts) | set(cur_counts)):
        before, after = prev_counts.get(alg, 0), cur_counts.get(alg, 0)
        if before != after:
            changes.append({"algorithm": alg, "before": before, "after": after, "delta": after - before})
    changes.sort(key=lambda c: -abs(c["delta"]))

    new_sorted = sorted(new, key=lambda f: (f.classification != CLASS_QV, f.priority, f.algorithm, f.location))
    prev_readiness = int((previous_summary or {}).get("readiness_percent", 0))
    diff.update(
        {
            "new_findings": len(new),
            "resolved_findings": len(resolved_ids),
            "new_algorithms": sorted(set(cur_counts) - set(prev_counts)),
            "removed_algorithms": sorted(set(prev_counts) - set(cur_counts)),
            "algorithm_changes": changes,
            "readiness_percent": summary["readiness_percent"],
            "readiness_delta": summary["readiness_percent"] - prev_readiness,
            "new_by_classification": _by_class(new),
            "new": [
                {**_expand(f.fid, _compact(f)), "risk": f.risk, "target": f.target}
                for f in new_sorted[:MAX_LISTED_CHANGES]
            ],
            "resolved": [_expand(fid, previous_index[fid]) for fid in resolved_ids[:MAX_LISTED_CHANGES]],
            "truncated": len(new) > MAX_LISTED_CHANGES or len(resolved_ids) > MAX_LISTED_CHANGES,
        }
    )
    return diff


def _by_class(findings) -> Dict[str, int]:
    out = {CLASS_QV: 0, CLASS_READY: 0, "context": 0}
    for f in findings:
        out[f.classification] = out.get(f.classification, 0) + 1
    return out
