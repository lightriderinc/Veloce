#!/usr/bin/env python3
"""Run the qSearch host inventory once and print what it collected.

Used by the release workflows as a smoke check of the native collectors on
the build host. Fails when the run fails or the CBOM is not a CycloneDX 1.6
document with components. Prints counts and labels only, no file content.
"""
import json
import os
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
QSEARCH = os.environ.get("VELOCE_QSEARCH", str(ROOT / "build" / "bin" / "qsearch"))


def main() -> int:
    with tempfile.TemporaryDirectory() as tmp:
        out = Path(tmp) / "host"
        run = subprocess.run([QSEARCH, "system", "--out", str(out), "--quiet"],
                             capture_output=True, text=True)
        if run.returncode != 0:
            print(run.stderr, file=sys.stderr)
            return run.returncode
        findings = json.loads((out / "findings.json").read_text(encoding="utf-8"))
        cbom = json.loads((out / "cbom.cdx.json").read_text(encoding="utf-8"))
        inventory = json.loads((out / "m2302-inventory.json").read_text(encoding="utf-8"))
        run_log = (out / "qsearch-run.log").read_text(encoding="utf-8")

    kinds = Counter()
    for finding in findings["findings"]:
        label = finding["algorithm"]
        kinds[label.split(":")[0] if ":" in label else label] += 1
    print(f"qSearch {findings['tool_version']} host inventory")
    print("operating system:",
          inventory["information_system"]["item_6_operating_system"]["value"])
    print("findings:", len(findings["findings"]))
    for kind, count in sorted(kinds.items()):
        print(f"  {count:4}  {kind}")
    with_length = [f for f in findings["findings"] if f["key_length_bits"]]
    print("findings with a key length:", len(with_length))
    stores = [f["detail"] for f in findings["findings"]
              if f["algorithm"].startswith("OS certificate")]
    for detail in stores:
        print("certificate store:", detail[:300])
    for line in run_log.splitlines():
        if line.startswith(("duration_ms", "collector_ms_", "host_info_ms")):
            print(line)
    print("CBOM components:", len(cbom["components"]),
          "| inventory entries:", len(inventory["entries"]))
    if cbom.get("specVersion") != "1.6" or not cbom["components"]:
        print("the CBOM is not a CycloneDX 1.6 document with components",
              file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
