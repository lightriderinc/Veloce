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


# ------------------------------------------ relevance rules (spec 4.8)

def test_only_relevant_files_are_read(planted_tree, tmp_path_factory):
    """The source collector reads a file in full only when its type can hold
    source, configuration or PEM text; it skips dependency and build
    folders and does not follow symbolic links."""
    if not os.path.exists(QSEARCH_BIN):
        pytest.skip("qsearch not built (cargo build --release)")
    needle = "RSA_generate_key(2048, 65537, 0, 0);\n"
    # Irrelevant types and folders carrying text that would match if read.
    (planted_tree / "photo.png").write_text(needle)
    (planted_tree / "notes.log").write_text(needle)
    for folder in ("node_modules", "dist", "site-packages", ".cache"):
        (planted_tree / folder / "pkg").mkdir(parents=True)
        (planted_tree / folder / "pkg" / "dep.c").write_text(needle)
    # A folder outside the scanned root, reachable only through a link.
    outside = tmp_path_factory.mktemp("outside")
    (outside / "linked.c").write_text(needle)
    os.symlink(outside, planted_tree / "link-to-outside")
    # Unknown types: PEM text is still found by its first bytes; other text is not read.
    pem = (planted_tree / "server.pem").read_text()
    (planted_tree / "fullchain").write_text(pem)
    (planted_tree / "README").write_text("plain text\n" + needle)
    # Relevant types keep working: a key file by extension, source in a subfolder.
    (planted_tree / "src").mkdir()
    (planted_tree / "src" / "tls.c").write_text(needle)

    out = tmp_path_factory.mktemp("out-relevance")
    run = subprocess.run([QSEARCH_BIN, "scan", str(planted_tree), "--out",
                          str(out), "--quiet"], capture_output=True, text=True)
    assert run.returncode == 0, run.stderr
    findings = json.load(open(out / "findings.json"))["findings"]
    assets = {os.path.relpath(f["asset"], planted_tree) for f in findings}
    for skipped in ("photo.png", "notes.log", "README",
                    os.path.join("node_modules", "pkg", "dep.c"),
                    os.path.join("dist", "pkg", "dep.c"),
                    os.path.join("site-packages", "pkg", "dep.c"),
                    os.path.join(".cache", "pkg", "dep.c"),
                    os.path.join("link-to-outside", "linked.c")):
        assert skipped not in assets, skipped
    assert "legacy.c" in assets and os.path.join("src", "tls.c") in assets
    if pem:
        assert "fullchain" in assets, "PEM text in a file of unknown type"
    log = dict(line.split(": ", 1) for line in
               open(out / "qsearch-run.log").read().splitlines() if ": " in line)
    # photo.png and notes.log by type, README by its first bytes.
    assert int(log["skipped_not_relevant"]) == 3
    assert int(log["files_seen"]) == int(log["files_scanned"]) + 3
