"""Gate G2 (spec 4.8): the CBOM is a CycloneDX 1.6 file other tools can read,
and the inventory carries the OMB M-23-02 Section II items as the CISA
strategy for automated discovery and inventory tools assigns them."""
import csv
import json
import os
import re
import subprocess
from pathlib import Path

import pytest

from conftest import QSEARCH_BIN, cyclonedx_schema_errors as _schema_errors


def _run(args):
    if not os.path.exists(QSEARCH_BIN):
        pytest.skip("qsearch not built (cargo build --release)")
    r = subprocess.run([QSEARCH_BIN, *args, "--quiet"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr


@pytest.fixture()
def tree(planted_tree):
    """The planted tree plus an EC certificate and a named-curve mention."""
    (planted_tree / "tls.conf").write_text(
        "groups = X25519MLKEM768:secp256r1\n")
    made = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "ec", "-pkeyopt",
         "ec_paramgen_curve:P-384", "-keyout", os.devnull, "-out",
         str(planted_tree / "ec.crt"), "-days", "1", "-nodes", "-subj",
         "/O=Gate/CN=gate-ec"], capture_output=True)
    if made.returncode != 0 or not (planted_tree / "server.pem").read_text():
        pytest.skip("openssl unavailable; no planted certificates")
    return planted_tree


@pytest.fixture()
def scan(tree, tmp_path):
    out = tmp_path / "out"
    _run(["scan", str(tree), "--out", str(out)])
    return out


def test_cbom_validates_against_the_cyclonedx_1_6_schema(scan, tmp_path):
    assert _schema_errors(json.loads((scan / "cbom.cdx.json").read_text())) == []
    # The automatic run adds the host collectors (libraries, keys, stores).
    auto = tmp_path / "auto"
    _run(["auto", "--out", str(auto)])
    assert _schema_errors(json.loads((auto / "cbom.cdx.json").read_text())) == []


def test_cbom_follows_the_rules_other_cbom_tools_apply(scan, tree):
    bom = json.loads((scan / "cbom.cdx.json").read_text())
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.6"
    assert bom["version"] == 1
    assert re.fullmatch(r"urn:uuid:[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-"
                        r"[89ab][0-9a-f]{3}-[0-9a-f]{12}", bom["serialNumber"])
    meta = bom["metadata"]
    assert re.fullmatch(r"\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ", meta["timestamp"])
    assert meta["tools"]["components"][0]["name"] == "qSearch"
    assert meta["component"]["bom-ref"] == "veloce-subject"

    components = bom["components"]
    refs = [c["bom-ref"] for c in components]
    assert len(set(refs)) == len(refs), "every component has a unique bom-ref"
    assert not any("@" in c["name"] for c in components)
    detail = {"algorithm": "algorithmProperties",
              "certificate": "certificateProperties",
              "protocol": "protocolProperties",
              "related-crypto-material": "relatedCryptoMaterialProperties"}
    for c in components:
        if c["type"] != "cryptographic-asset":
            assert "cryptoProperties" not in c
            continue
        crypto = c["cryptoProperties"]
        assert set(crypto) <= {"assetType", "oid", detail[crypto["assetType"]]}
        assert detail[crypto["assetType"]] in crypto
        if crypto["assetType"] == "algorithm":
            assert crypto["algorithmProperties"]["primitive"], c["name"]

    # The dependency graph names only components of this file.
    known = set(refs) | {"veloce-subject"}
    nodes = {d["ref"]: d.get("dependsOn", []) for d in bom["dependencies"]}
    assert set(nodes) == known
    assert set(nodes["veloce-subject"]) == set(refs)
    assert all(set(targets) <= known for targets in nodes.values())

    # Evidence is a place and a line; source text is never copied.
    by_name = {c["name"]: c for c in components}
    ecdsa = by_name["ECDSA"]["evidence"]["occurrences"]
    assert ecdsa == [{"location": str(tree / "legacy.c"), "line": 3,
                      "additionalContext": "pattern ECDSA_sign"}]
    assert "siglen" not in json.dumps(bom)


def test_cbom_describes_algorithms_for_classification(scan):
    bom = json.loads((scan / "cbom.cdx.json").read_text())
    by_name = {c["name"]: c["cryptoProperties"] for c in bom["components"]
               if c["type"] == "cryptographic-asset"}
    rsa = by_name["RSA"]
    assert rsa["oid"] == "1.2.840.113549.1.1.1"
    assert rsa["algorithmProperties"]["primitive"] == "pke"
    assert rsa["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    assert by_name["ECDSA"]["algorithmProperties"]["primitive"] == "signature"
    assert by_name["DH"]["algorithmProperties"]["primitive"] == "key-agree"
    curve = by_name["EC-secp256r1"]["algorithmProperties"]
    assert curve["curve"] == "secp256r1" and curve["classicalSecurityLevel"] == 128
    # PQC algorithms carry the name and the level a consumer rates as safe.
    assert by_name["ML-KEM"]["algorithmProperties"]["primitive"] == "kem"
    hybrid = by_name["X25519MLKEM768"]["algorithmProperties"]
    assert hybrid["nistQuantumSecurityLevel"] == 3
    assert by_name["TLS (OpenSSL)"]["protocolProperties"] == {"type": "tls"}


def test_cbom_certificates_carry_key_and_signature_references(scan):
    bom = json.loads((scan / "cbom.cdx.json").read_text())
    by_ref = {c["bom-ref"]: c for c in bom["components"]}
    certs = {c["name"]: c for c in bom["components"]
             if c.get("cryptoProperties", {}).get("assetType") == "certificate"}
    assert set(certs) == {"gate-test", "gate-ec"}

    rsa = certs["gate-test"]["cryptoProperties"]["certificateProperties"]
    assert rsa["subjectName"] == "CN=gate-test" == rsa["issuerName"]
    assert rsa["certificateFormat"] == "X.509"
    assert rsa["notValidBefore"] < rsa["notValidAfter"]
    assert certs["gate-test"]["hashes"][0]["alg"] == "SHA-256"
    key = by_ref[rsa["subjectPublicKeyRef"]]["cryptoProperties"][
        "relatedCryptoMaterialProperties"]
    assert key["type"] == "public-key" and key["size"] == 2048
    key_alg = by_ref[key["algorithmRef"]]
    assert key_alg["name"] == "RSA-2048"
    assert key_alg["cryptoProperties"]["algorithmProperties"][
        "parameterSetIdentifier"] == "2048"
    signature = by_ref[rsa["signatureAlgorithmRef"]]
    assert signature["name"] == "RSA-PKCS1-1.5-SHA-256"
    assert signature["cryptoProperties"]["oid"] == "1.2.840.113549.1.1.11"

    ec = certs["gate-ec"]["cryptoProperties"]["certificateProperties"]
    assert ec["subjectName"] == "CN=gate-ec, O=Gate"
    ec_key = by_ref[ec["subjectPublicKeyRef"]]["cryptoProperties"][
        "relatedCryptoMaterialProperties"]
    assert ec_key["size"] == 384
    assert by_ref[ec_key["algorithmRef"]]["name"] == "EC-secp384r1"
    assert by_ref[ec["signatureAlgorithmRef"]]["name"].startswith("ECDSA-SHA-")


def test_every_evaluated_asset_is_one_component(scan):
    bom = json.loads((scan / "cbom.cdx.json").read_text())
    ev = json.loads((scan / "evaluation.json").read_text())
    labelled = {}
    for comp in bom["components"]:
        props = {p["name"]: p["value"] for p in comp.get("properties", [])}
        if "veloce:label" in props:
            assert props["veloce:label"] not in labelled
            labelled[props["veloce:label"]] = props
    assert list(labelled) == [a["name"] for a in ev["assets"]]
    for asset in ev["assets"]:
        props = labelled[asset["name"]]
        assert props["veloce:priority"] == asset["priority"]
        assert props["veloce:risk"] == asset["risk"]
        assert props["veloce:classification"] == asset["classification"]
        assert props["veloce:occurrences"] == str(asset["occurrences"])


def test_findings_report_key_length_and_discovery_type(scan):
    doc = json.loads((scan / "findings.json").read_text())
    certs = {f["certificate"]["subject"]: f for f in doc["findings"]
             if f["certificate"]}
    assert certs["CN=gate-test"]["key_length_bits"] == 2048
    # Named with the key size, like a key file (qSearch 1.6.0)
    assert certs["CN=gate-test"]["algorithm"] == "RSA-2048"
    assert certs["CN=gate-ec, O=Gate"]["algorithm"] == "ECDSA/ECDH P-384"
    assert certs["CN=gate-ec, O=Gate"]["key_length_bits"] == 384
    assert certs["CN=gate-ec, O=Gate"]["certificate"]["curve"] == "secp384r1"
    assert {f["discovery_type"] for f in doc["findings"]} == {"file system"}
    source = next(f for f in doc["findings"] if f["algorithm"] == "ECDSA")
    assert source["key_length_bits"] is None and source["certificate"] is None
    rows = list(csv.DictReader(open(scan / "findings.csv")))
    assert {r["key_length_bits"] for r in rows} >= {"", "2048", "384"}


# ---------------------------------- OMB M-23-02 inventory (CISA strategy)

KEYS = "creation and exchange of encryption keys"
CONNECTIONS = "encrypted connections"
SIGNATURES = "creation and validation of digital signatures"
CSV_HEADERS = [
    "Item 1: FISMA system identifier", "Item 2: FIPS 199 categorization",
    "Item 3: HVA identifier", "Item 4: Algorithm", "Item 4: Service provided",
    "Item 4: Key length (bits)", "Item 5: Software package",
    "Item 5: Package type", "Item 5: Vendor or developer",
    "Item 6: Operating system", "Item 7: Hosting",
    "Item 8: Data lifecycle and time to live", "Item 9: Notes", "Asset",
    "Occurrences", "Evidence", "Discovery type",
    "M-23-02 Appendix B algorithm", "Migration priority",
    "Recommended replacement"]


def test_inventory_fills_the_items_an_automated_tool_can_collect(scan, tree):
    inv = json.loads((scan / "m2302-inventory.json").read_text())
    assert inv["format"] == "veloce-m2302-inventory/2"
    assert "M-23-02" in inv["reference"]["memorandum"]
    assert "CISA" in inv["reference"]["strategy"]
    system = inv["information_system"]
    # Item 6 is read from the computer; the manual items stay empty.
    os_item = system["item_6_operating_system"]
    assert os_item["collection"] == "automated" and os_item["name"]
    assert os_item["value"].startswith(os_item["name"])
    for item in ("item_1_fisma_system_identifier", "item_2_fips_199_categorization",
                 "item_3_hva_identifier", "item_7_hosting",
                 "item_8_data_lifecycle", "item_9_notes"):
        assert system[item] == {"value": "", "collection": "manual, not supplied"}
    assert inv["inventory_profile_loaded"] is False
    assert len(inv["automated_items"]) == 3 and len(inv["manual_items"]) == 6

    coverage = {c["type"]: c["covered"] for c in inv["discovery_coverage"]}
    assert coverage == {"file system": True, "software package": False,
                        "network": False, "database system": False}

    entries = inv["entries"]
    assert entries and all(e["quantum_vulnerable"] for e in entries)
    by = {(Path(e["asset"]).name, e["cryptographic_algorithm"]): e for e in entries}
    # Item 4: algorithm, the M-23-02 service, and the key length.
    assert by[("legacy.c", "RSA")]["service_provided"] == f"{KEYS}; {SIGNATURES}"
    assert by[("legacy.c", "DH")]["service_provided"] == KEYS
    assert by[("legacy.c", "ECDSA")]["service_provided"] == SIGNATURES
    cert = by[("server.pem", "RSA-2048")]
    assert cert["key_length_bits"] == 2048 and cert["service_provided"] == SIGNATURES
    assert cert["certificate"]["subject"] == "CN=gate-test"
    assert by[("ec.crt", "ECDSA/ECDH P-384")]["key_length_bits"] == 384
    assert by[("tls.conf", "ECDSA/ECDH P-256")]["key_length_bits"] == 256
    assert all(e["appendix_b_algorithm"] for e in entries)
    assert all(e["operating_system"] == os_item["value"] for e in entries)
    assert all(e["discovery_type"] == "file system" for e in entries)
    # Item 5 is not guessed for the scanned party's own files.
    assert cert["software_package_type"] == "not determined"
    counts = inv["counts"]
    assert counts["entries"] == len(entries)
    assert counts["key_length_determined"] + counts["key_length_not_determined"] \
        == len(entries)

    rows = list(csv.reader(open(scan / "m2302-inventory.csv")))
    assert rows[0] == CSV_HEADERS and len(rows) == len(entries) + 1
    record = dict(zip(rows[0], next(r for r in rows[1:] if r[13].endswith("server.pem"))))
    assert record["Item 4: Algorithm"] == "RSA-2048"
    assert record["Item 4: Key length (bits)"] == "2048"
    assert record["Item 1: FISMA system identifier"] == ""


def test_inventory_profile_supplies_the_manual_items(tree, tmp_path):
    profile = tmp_path / "inventory-profile.json"
    profile.write_text(json.dumps({
        "fisma_system_id": "FISMA-0042", "fips199_categorization": "High",
        "hva_identifier": "HVA-7", "hosting": "Agency, on premise",
        "data_lifecycle": "Personnel records; protect until 2050",
        "notes": "Pilot system", "software_package_type": "Other (custom software)",
        "software_package_vendor": "Agency development team"}))
    out = tmp_path / "out"
    _run(["scan", str(tree), "--out", str(out), "--inventory-profile", str(profile)])
    inv = json.loads((out / "m2302-inventory.json").read_text())
    assert inv["inventory_profile_loaded"] is True
    assert inv["information_system"]["item_1_fisma_system_identifier"] == {
        "value": "FISMA-0042", "collection": "manual, from the inventory profile"}
    assert inv["information_system"]["item_7_hosting"]["value"] == "Agency, on premise"
    assert all(e["software_package_type"] == "Other (custom software)"
               for e in inv["entries"])
    rows = list(csv.DictReader(open(out / "m2302-inventory.csv")))
    assert {r["Item 1: FISMA system identifier"] for r in rows} == {"FISMA-0042"}
    assert {r["Item 2: FIPS 199 categorization"] for r in rows} == {"High"}
    assert {r["Item 8: Data lifecycle and time to live"] for r in rows} == {
        "Personnel records; protect until 2050"}
    assert {r["Item 5: Vendor or developer"] for r in rows} == {
        "Agency development team"}

    # An unreadable profile is ignored; the run still completes.
    profile.write_text("{not json")
    _run(["scan", str(tree), "--out", str(out), "--inventory-profile", str(profile)])
    assert json.loads((out / "m2302-inventory.json").read_text())[
        "inventory_profile_loaded"] is False


def test_host_inventory_reports_software_packages_and_key_lengths(tmp_path):
    out = tmp_path / "host"
    _run(["system", "--out", str(out)])
    inv = json.loads((out / "m2302-inventory.json").read_text())
    coverage = {c["type"]: c["covered"] for c in inv["discovery_coverage"]}
    assert coverage["software package"] is True and coverage["network"] is False
    keys = [e for e in inv["entries"]
            if e["cryptographic_algorithm"].startswith("SSH host key")]
    if not keys:
        pytest.skip("no SSH host keys on this host")
    assert all(e["software_package"] == "OpenSSH server" for e in keys)
    assert all(e["service_provided"] == SIGNATURES for e in keys)
    assert all(e["key_length_bits"] >= 256 for e in keys
               if "unrecognized" not in e["cryptographic_algorithm"])
