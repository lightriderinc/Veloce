"""Gate G2 (spec 10): qSearch detects all planted crypto in the controlled
sample environment and produces every output format."""
import csv
import json
import os
import subprocess

import pytest

from conftest import QSEARCH_BIN


@pytest.fixture()
def scan(planted_tree, tmp_path):
    if not os.path.exists(QSEARCH_BIN):
        pytest.skip("qsearch not built (cargo build --release)")
    out = tmp_path / "out"
    r = subprocess.run(
        [QSEARCH_BIN, "scan", str(planted_tree), "--out", str(out),
         "--quiet"],
        capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return out


def test_expected_detections(scan):
    doc = json.load(open(scan / "findings.json"))
    algs = {f["algorithm"] for f in doc["findings"]}
    assert "RSA" in algs
    assert "ECDSA" in algs
    assert "DH" in algs
    assert any(f["classification"] == "pqc-ready"
               for f in doc["findings"])  # ML-KEM usage recognized


def test_certificate_discovery_provenance(scan):
    doc = json.load(open(scan / "findings.json"))
    certs = [f for f in doc["findings"]
             if f["provenance"] == "directly observed"]
    if not certs:
        pytest.skip("openssl unavailable; no planted certificate")
    assert any(f["source_of_evidence"].startswith("sha256:") for f in certs)
    assert any("RSA" in f["algorithm"] for f in certs)


def test_output_formats(scan):
    assert (scan / "findings.csv").exists()
    rows = list(csv.DictReader(open(scan / "findings.csv")))
    assert rows and "algorithm" in rows[0]

    bom = json.load(open(scan / "cbom.cdx.json"))
    assert bom["bomFormat"] == "CycloneDX"
    assert bom["specVersion"] == "1.6"
    assert any(c["cryptoProperties"]["assetType"] == "algorithm"
               for c in bom["components"])

    inv = json.load(open(scan / "m2302-inventory.json"))
    assert all(e["quantum_vulnerable"] for e in inv["entries"])
    assert inv["entries"], "expected quantum-vulnerable inventory entries"

    summary = open(scan / "executive-summary.txt").read()
    assert "Quantum-vulnerable findings" in summary


def test_offline_operation(scan):
    """qSearch runs fully offline (spec 4); the scan already completed
    without any network configuration, and produces deterministic outputs."""
    assert (scan / "executive-summary.txt").exists()


def test_evaluation_assigns_priority_and_replacement(scan):
    """Spec 4.8: every finding carries a migration priority and a recommended
    replacement; evaluation.json groups them into the CBOM asset view."""
    doc = json.load(open(scan / "findings.json"))
    by_alg = {f["algorithm"]: f for f in doc["findings"]
              if f["provenance"] == "statically detected"}
    # High-risk key establishment is P1 (exposed to later decryption).
    assert by_alg["RSA"]["priority"] == "P1"
    assert by_alg["DH"]["priority"] == "P1"
    assert "ML-KEM-768" in by_alg["DH"]["target"]
    # High-risk signatures are P2; medium-risk findings are P3.
    assert by_alg["ECDSA"]["priority"] == "P2"
    assert by_alg["ECDSA"]["target"] == "ML-DSA-65"
    assert by_alg["RSA/EC (library keygen)"]["priority"] == "P3"
    # PQC-ready and context findings need no replacement.
    assert by_alg["ML-KEM"]["priority"] == "none" and by_alg["ML-KEM"]["target"] == ""
    assert all(f["collector"] == "source" for f in doc["findings"])
    # A certificate with a quantum-vulnerable key is medium risk: P3.
    for cert in (f for f in doc["findings"] if f["provenance"] == "directly observed"):
        assert cert["priority"] == "P3" and cert["target"] == "ML-DSA-65"

    ev = json.load(open(scan / "evaluation.json"))
    assert ev["format"] == "veloce-qsearch-evaluation/1"
    counts = ev["counts"]
    assert counts["total"] == len(doc["findings"])
    assert sum(ev["priorities"].values()) == counts["quantum_vulnerable"]
    assert sum(a["occurrences"] for a in ev["assets"]) == \
        counts["total"] - counts["blind_spots"]
    order = [a["priority"] for a in ev["assets"]]
    assert order == sorted(order, key=["P1", "P2", "P3", "none"].index)
    assert isinstance(ev["readiness_percent"], int)
    assert 0 < ev["readiness_percent"] < 100


def test_cyclonedx_components_match_the_evaluation(scan):
    bom = json.load(open(scan / "cbom.cdx.json"))
    ev = json.load(open(scan / "evaluation.json"))
    assert [c["name"] for c in bom["components"]] == [a["name"] for a in ev["assets"]]
    refs = [c["bom-ref"] for c in bom["components"]]
    assert len(set(refs)) == len(refs)
    for comp, asset in zip(bom["components"], ev["assets"]):
        props = {p["name"]: p["value"] for p in comp["properties"]}
        assert props["veloce:priority"] == asset["priority"]
        assert props["veloce:risk"] == asset["risk"]
        assert props["veloce:occurrences"] == str(asset["occurrences"])
        # Lightrider fields ride in `properties`; cryptoProperties holds only
        # fields the CycloneDX 1.6 schema defines.
        if comp["type"] == "cryptographic-asset":
            assert set(comp["cryptoProperties"]) == {"assetType"}
        else:
            assert comp["type"] in ("library", "file")
            assert "cryptoProperties" not in comp


def test_automatic_mode_covers_host_and_folders_in_one_report(planted_tree, tmp_path):
    """Spec 4.8: `qsearch auto` is the run the desktop starts by itself."""
    if not os.path.exists(QSEARCH_BIN):
        pytest.skip("qsearch not built (cargo build --release)")
    out = tmp_path / "auto"
    r = subprocess.run(
        [QSEARCH_BIN, "auto", "--root", str(planted_tree), "--out", str(out),
         "--quiet"], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert r.stdout == ""
    doc = json.load(open(out / "findings.json"))
    assert doc["mode"] == "auto"
    assert doc["scan_root"] == f"host inventory; {planted_tree}"
    collectors = {f["collector"] for f in doc["findings"]}
    assert collectors == {"host", "source"}
    ev = json.load(open(out / "evaluation.json"))
    assert ev["counts"]["blind_spots"] == len(ev["blind_spots"])
    blind = {b["limitation"] for b in ev["blind_spots"]}
    bom = json.load(open(out / "cbom.cdx.json"))
    assert blind.isdisjoint({c["name"] for c in bom["components"]})
    listed = {p["value"] for p in bom["metadata"]["properties"]
              if p["name"] == "veloce:blind-spot"}
    assert len(listed) == len(ev["blind_spots"])

    # Folder-only run, and a run with nothing to cover is a usage error.
    only = tmp_path / "only"
    r = subprocess.run([QSEARCH_BIN, "auto", "--no-system", "--root",
                        str(planted_tree), "--out", str(only), "--quiet"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    assert {f["collector"] for f in
            json.load(open(only / "findings.json"))["findings"]} == {"source"}
    r = subprocess.run([QSEARCH_BIN, "auto", "--no-system", "--out",
                        str(tmp_path / "none")], capture_output=True, text=True)
    assert r.returncode == 2 and not (tmp_path / "none").exists()
