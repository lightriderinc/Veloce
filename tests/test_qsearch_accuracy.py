"""Phase 2, scanner accuracy: whole names (the longer name wins), names in
comments and documentation reported as mentions, and old reports and
Veloce's own exports skipped by the scanner itself."""
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

from conftest import QSEARCH_BIN

sys.path.insert(0, str(Path(__file__).parents[1]))
from desktop.veloce_connect.cbom import build_cbom, validate  # noqa: E402
from desktop.veloce_connect.model import load_run  # noqa: E402

pytestmark = pytest.mark.skipif(not os.path.exists(QSEARCH_BIN), reason="qsearch not built (cargo build --release)")


def _scan(root, out):
    r = subprocess.run([QSEARCH_BIN, "scan", str(root), "--out", str(out), "--quiet"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    return json.loads((out / "findings.json").read_text())["findings"]


@pytest.fixture()
def project(tmp_path):
    root = tmp_path / "project"
    root.mkdir()
    (root / "tls.conf").write_text(
        "# Post-quantum first; X25519 stays as the fallback\n"
        "Groups = X25519MLKEM768:X25519\n")
    (root / "server.go").write_text(
        "package main\n"
        "// TODO: drop RSA_generate_key once ML-KEM is everywhere\n"
        "var groups = []tls.CurveID{tls.X25519MLKEM768}\n"
        "/* old code:\n"
        "   ECDSA_sign(...)\n"
        "*/\n"
        "url := \"https://example.com/DH_generate_key\"\n")
    (root / "legacy.py").write_text(
        '"""Signs with ECDSA_sign. Uses MD5 for checksums."""\n'
        "import hashlib\n"
        "h = hashlib.new('MD5')  # MD5 is weak\n")
    (root / "README.md").write_text("We replaced RSA-2048 and DiffieHellman with ML-KEM.\n")
    (root / "SRC4.c").write_text("int SRC4 = 4; /* not RC4 */\n")
    return root


def test_whole_names_mentions_and_longest_match(project, tmp_path):
    found = _scan(project, tmp_path / "out")
    used = {(Path(f["asset"]).name, f["algorithm"]) for f in found if f["provenance"] == "statically detected"}
    mentioned = {(Path(f["asset"]).name, f["algorithm"]) for f in found if f["provenance"].startswith("mentioned")}
    # tls.conf: the hybrid and the classical fallback are both really configured.
    assert ("tls.conf", "X25519MLKEM768 hybrid") in used and ("tls.conf", "X25519") in used
    # server.go: Go's tls.X25519MLKEM768 is the hybrid only, not also X25519.
    assert ("server.go", "X25519MLKEM768 hybrid") in used and ("server.go", "X25519") not in used
    # Comments are mentions; a name inside a string is code, "https://" does not start a comment.
    assert {("server.go", "RSA"), ("server.go", "ML-KEM"), ("server.go", "ECDSA")} <= mentioned
    assert ("server.go", "DH") in used
    # Python: docstring and # comment are mentions; the string argument is use.
    assert ("legacy.py", "ECDSA") in mentioned and ("legacy.py", "MD5") in used
    # Documentation is all mention.
    assert {("README.md", "RSA-2048"), ("README.md", "DH"), ("README.md", "ML-KEM")} <= mentioned
    assert not any(n == "README.md" for n, _ in used)
    # SRC4 is not RC4, and the comment "not RC4" is only a mention.
    assert ("SRC4.c", "RC4") in mentioned and ("SRC4.c", "RC4") not in used
    for f in found:
        if f["provenance"].startswith("mentioned"):
            assert f["classification"] == "context" and f["priority"] == "none" and f["confidence"] == "low"
    evaluation = json.loads((tmp_path / "out" / "evaluation.json").read_text())
    assert evaluation["counts"]["mentions"] == sum(1 for f in found if f["provenance"].startswith("mentioned"))
    assert "RSA-2048" not in {a["name"] for a in evaluation["assets"]}     # only ever mentioned


def test_old_reports_and_own_exports_are_skipped(project, tmp_path):
    first = tmp_path / "first"
    _scan(project, first)
    shutil.copytree(first, project / "copy-of-old-report")
    (project / "veloce-sonar-issues.json").write_text('{"rules": [{"name": "RSA_generate_key ML-KEM"}]}')
    (project / "veloce-cbom-laptop-20261207T000000Z.cdx.json").write_text('{"name": "X25519MLKEM768"}')
    found = _scan(project, tmp_path / "second")
    assert not any("copy-of-old-report" in f["asset"] or "veloce-" in Path(f["asset"]).name for f in found)
    log = (tmp_path / "second" / "qsearch-run.log").read_text()
    assert "skipped_report_folders: 1" in log and "skipped_veloce_outputs: 2" in log


def test_mentions_stay_out_of_counts_and_the_cbom(project, tmp_path):
    out = tmp_path / "out"
    found = _scan(project, out)
    run = load_run(out, host="h")
    assert len(run.mentions) == sum(1 for f in found if f["provenance"].startswith("mentioned")) > 0
    assert all(not f.provenance.startswith("mentioned") for f in run.findings)
    assert run.summary()["mentions"] == len(run.mentions)
    cbom = build_cbom(run)
    assert validate(cbom)[0] in ("valid", "skipped")
    names = {c["name"] for c in cbom["components"]}
    assert "RSA-2048" not in names and "ECDSA" not in names        # only mentioned
    assert "X25519MLKEM768" in names
    evidence = json.dumps(cbom)
    assert "README.md" not in evidence


def test_skip_folders_and_private_keys(tmp_path):
    root = tmp_path / "root"
    (root / "app").mkdir(parents=True)
    (root / "copy-of-veloce" / "src").mkdir(parents=True)
    (root / "app" / "server.key").write_text("-----BEGIN RSA PRIVATE KEY-----\nMIIE\n-----END RSA PRIVATE KEY-----\n")
    (root / "app" / "ec.pem").write_text("-----BEGIN EC PRIVATE KEY-----\nMHcC\n-----END EC PRIVATE KEY-----\n")
    (root / "app" / "NOTES.md").write_text("Never commit -----BEGIN RSA PRIVATE KEY----- files\n")
    (root / "copy-of-veloce" / "src" / "patterns.rs").write_text('needle: "DiffieHellman"\n')
    (root / "app" / "scanner.rs").write_text('Pattern { needle: "BEGIN RSA PRIVATE KEY", algorithm: "RSA" }\n')
    out = tmp_path / "out"
    r = subprocess.run([QSEARCH_BIN, "scan", str(root), "--out", str(out), "--quiet",
                        "--skip", str(root / "copy-of-veloce")], capture_output=True, text=True)
    assert r.returncode == 0, r.stderr
    found = json.loads((out / "findings.json").read_text())["findings"]
    assert not any("copy-of-veloce" in f["asset"] for f in found)
    assert "skipped_chosen_folders: 1" in (out / "qsearch-run.log").read_text()
    cbom = json.loads((out / "cbom.cdx.json").read_text())
    assert validate(cbom)[0] in ("valid", "skipped")
    by_ref = {c["bom-ref"]: c for c in cbom["components"]}
    keys = {c["name"]: by_ref[c["cryptoProperties"]["relatedCryptoMaterialProperties"]["algorithmRef"]]["name"]
            for c in cbom["components"]
            if (c.get("cryptoProperties") or {}).get("relatedCryptoMaterialProperties", {}).get("type") == "private-key"}
    assert keys == {"RSA private key (server.key)": "RSA", "EC private key (ec.pem)": "EC"}   # not scanner.rs
    assert not any(f["asset"].endswith("scanner.rs") and f["cryptographic_service"] == "key material at rest" for f in found)


def test_veloce_skips_its_own_folders_automatically(tmp_path):
    """Veloce's source, a qsearch crate, an unpacked package and an install
    are skipped without any setting; a Veloce folder chosen as the root is
    scanned whole."""
    root = tmp_path / "C"
    repo = root / "Downloads" / "veloce-1.4"
    (repo / "qsearch" / "src").mkdir(parents=True)
    (repo / "desktop").mkdir(parents=True)
    (repo / "qsearch" / "src" / "patterns.rs").write_text('needle: "DiffieHellman"\n')
    (repo / "qsearch" / "Cargo.toml").write_text('[package]\nname = "qsearch"\n')
    (repo / "desktop" / "veloce_desktop.py").write_text("RSA_generate_key(2048)\n")
    crate = root / "work" / "qsearch-only"
    (crate / "src").mkdir(parents=True)
    (crate / "Cargo.toml").write_text('[package]\nname = "qsearch"\nversion = "1.4.0"\n')
    (crate / "src" / "patterns.rs").write_text('needle: "ECDH_compute_key"\n')
    package = root / "Downloads" / "veloce-1.3.0-windows-x86_64"
    (package / "bin").mkdir(parents=True)
    for name in ("qsearch.exe", "veloce.exe"):
        (package / "bin" / name).write_bytes(b"MZ")
    (package / "README.txt").write_text("RSA_generate_key\n")
    install = root / "Program Files" / "Veloce"
    (install / "_internal").mkdir(parents=True)
    (install / "Veloce.exe").write_bytes(b"MZ")
    (install / "_internal" / "lib.py").write_text("RSA_generate_key(1)\n")
    other_rust = root / "work" / "other-crate"
    (other_rust / "src").mkdir(parents=True)
    (other_rust / "Cargo.toml").write_text('[package]\nname = "other"\n')
    (other_rust / "src" / "patterns.rs").write_text("RSA_generate_key(1);\n")   # not Veloce: scanned
    (root / "app").mkdir()
    (root / "app" / "real.c").write_text("RSA_generate_key(2048, 3, 0, 0);\n")

    found = _scan(root, tmp_path / "out")
    assets = {Path(f["asset"]).relative_to(root).parts[0:2] for f in found if f["collector"] == "source"}
    assert assets == {("app", "real.c"), ("work", "other-crate")}
    log = (tmp_path / "out" / "qsearch-run.log").read_text()
    assert "skipped_veloce_folders: 4" in log
    assert f"skipped_veloce_folder: {repo}" in log
    # Chosen on purpose: the whole Veloce folder is scanned.
    found = _scan(repo, tmp_path / "out2")
    assert {Path(f["asset"]).name for f in found if f["collector"] == "source"} == {"patterns.rs", "veloce_desktop.py"}
    assert "skipped_veloce_folders: 0" in (tmp_path / "out2" / "qsearch-run.log").read_text()


def test_saved_reports_and_cboms_are_skipped(tmp_path):
    """A scan report or CBOM saved as a single file lists algorithms; it is
    skipped by its content, whatever its name. Ordinary JSON is scanned."""
    root = tmp_path / "Downloads"
    root.mkdir()
    (root / "qsearch-1793188782096.json").write_text(json.dumps({"findings": [
        {"asset": "a.c", "algorithm": "RSA-2048", "classification": "quantum-vulnerable"},
        {"asset": "b.c", "algorithm": "ML-KEM", "classification": "pqc-ready"}]}, indent=2))
    (root / "pqc_migrate-scan.json").write_text(json.dumps([
        {"algorithm": "MD5", "classification": "quantum-vulnerable", "detail": "MD5"}]))
    (root / "inventory.cdx.json").write_text(json.dumps({
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "components": [{"type": "cryptographic-asset", "name": "RSA-2048",
                        "cryptoProperties": {"assetType": "algorithm"}}]}))
    (root / "app-config.json").write_text(json.dumps({"tls": {"cipher": "RSA-2048"}}))
    found = _scan(root, tmp_path / "out")
    assert {Path(f["asset"]).name for f in found if f["collector"] == "source"} == {"app-config.json"}
    log = (tmp_path / "out" / "qsearch-run.log").read_text()
    assert "skipped_report_files: 3" in log


def test_quantum_safe_is_listed_not_counted(tmp_path):
    """qSearch 1.6.0: AES, SHA-2 and HMAC are inventoried as quantum-safe and
    never counted as risk or in the readiness percentage; a comment is a
    mention, and the code parser tells a log message from a use."""
    import json, subprocess
    from desktop.veloce_connect import model
    (tmp_path / "app.py").write_text(
        "import hashlib, hmac\n"
        "from cryptography.hazmat.primitives.ciphers.aead import AESGCM\n"
        "digest = hashlib.sha256(data).hexdigest()\n"
        "tag = hmac.new(key, msg, hashlib.sha384)\n"
        "box = AESGCM(AESGCM.generate_key(bit_length=256))\n"
        "# TODO: replace rsa.generate_private_key\n"
        "log.info(\"RSA-2048 key too short\")\n")
    out = tmp_path / "out"
    subprocess.run([QSEARCH_BIN, "scan", str(tmp_path), "--out", str(out), "--quiet"], check=True, capture_output=True)
    doc = json.loads((out / "findings.json").read_text())
    used = [f for f in doc["findings"] if not f["provenance"].startswith("mentioned")]
    assert {f["classification"] for f in used} <= {"quantum-safe", "context"}, used
    assert any(f["classification"] == "quantum-safe" for f in used)
    mentions = [f for f in doc["findings"] if f["provenance"].startswith("mentioned")]
    assert sorted((f["algorithm"], f["provenance"]) for f in mentions) == [
        ("RSA", "mentioned in comment or documentation"), ("RSA-2048", "mentioned in text in a message")]
    ev = json.loads((out / "evaluation.json").read_text())
    assert ev["counts"]["quantum_vulnerable"] == 0 and ev["counts"]["quantum_safe"] >= 3
    run = model.load_run(out)
    assert run.summary()["quantum_safe"] == ev["counts"]["quantum_safe"]
    assert run.readiness_percent == 0 and run.summary()["quantum_vulnerable"] == 0
