"""Post-quantum TLS check (desktop/veloce_connect/pqctls.py): parsing of
OpenSSL 3.5 s_client output, hybrid certificate detection, the desktop
settings, and live handshakes against real OpenSSL servers (ML-DSA-87 chain
from an outside CA, classical ECDSA, untrusted chain). The live tests run when
OpenSSL 3.5 or later is found (VELOCE_OPENSSL or PATH) and skip otherwise."""
import os
import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "desktop"))

from desktop.veloce_connect import pqctls, tlsprobe  # noqa: E402

# Trimmed real OpenSSL 3.5.4 s_client output (certificate bodies removed).
MLDSA_OUTPUT = """Connecting to 127.0.0.1
CONNECTED(00000003)
---
Certificate chain
 0 s:O=External Test CA, CN=pq-server
   i:O=External Test CA, CN=pq-inter
   a:PKEY: ML-DSA-87, 20736 (bit); sigalg: ML-DSA-87
   v:NotBefore: Dec 11 17:51:32 2026 GMT; NotAfter: Dec 11 17:51:32 2027 GMT
 1 s:O=External Test CA, CN=pq-inter
   i:O=External Test CA, CN=pq-root
   a:PKEY: ML-DSA-87, 20736 (bit); sigalg: ML-DSA-87
   v:NotBefore: Dec 11 17:51:32 2026 GMT; NotAfter: Dec 11 17:51:32 2027 GMT
---
Peer signature type: mldsa87
Negotiated TLS1.3 group: SecP384r1MLKEM1024
---
Verification: OK
---
New, TLSv1.3, Cipher is TLS_AES_256_GCM_SHA384
Protocol: TLSv1.3
Verify return code: 0 (ok)
---
"""

ECDSA_UNTRUSTED_OUTPUT = """CONNECTED(00000003)
---
Certificate chain
 0 s:O=Classic CA, CN=ec-server
   i:O=Classic CA, CN=ec-root
   a:PKEY: EC, (secp384r1); sigalg: ecdsa-with-SHA256
---
Peer signature type: ecdsa_secp384r1_sha384
Negotiated TLS1.3 group: X25519MLKEM768
---
Verification error: unable to get local issuer certificate
---
New, TLSv1.3, Cipher is TLS_AES_128_GCM_SHA256
Protocol: TLSv1.3
Verify return code: 20 (unable to get local issuer certificate)
---
"""

REFUSED_OUTPUT = """CONNECTED(00000003)
40F7E7C4D97F0000:error:0A000410:SSL routines:ssl3_read_bytes:ssl/tls alert handshake failure:ssl/record/rec_layer_s3.c:916:SSL alert number 40
---
no peer certificate available
---
New, (NONE), Cipher is (NONE)
"""


def test_parse_ml_dsa_handshake():
    seen = pqctls.parse_s_client(MLDSA_OUTPUT)
    assert seen["connected"] and seen["protocol"] == "TLSv1.3"
    assert seen["signature"] == "ML-DSA-87" and seen["auth_post_quantum"]
    assert seen["group_raw"] == "SecP384r1MLKEM1024" and seen["kex_post_quantum"]
    assert seen["verified"]
    assert [(c["depth"], c["key"], c["signature"]) for c in seen["chain"]] == [
        (0, "ML-DSA-87", "ML-DSA-87"), (1, "ML-DSA-87", "ML-DSA-87")]
    assert seen["chain"][1]["issuer"].endswith("CN=pq-root")
    assert seen["hybrid"] is None


def test_parse_classical_untrusted_handshake():
    seen = pqctls.parse_s_client(ECDSA_UNTRUSTED_OUTPUT)
    assert seen["connected"] and not seen["auth_post_quantum"]
    assert seen["signature"] == "ECDSA P-384"
    assert not seen["verified"] and seen["verify_message"] == "unable to get local issuer certificate"
    assert seen["chain"][0]["key"] == "ECDSA P-384"
    assert seen["chain"][0]["signature"] == "ECDSA with SHA-256"


def test_parse_refused_handshake():
    seen = pqctls.parse_s_client(REFUSED_OUTPUT)
    assert not seen["connected"] and seen["error"] == "handshake failure"


def test_policy_misses_name_each_gap():
    seen = pqctls.parse_s_client(ECDSA_UNTRUSTED_OUTPUT)
    misses = pqctls._misses(seen, pqctls.PROFILES["cnsa2"])
    assert any("TLS_AES_128_GCM_SHA256" in m for m in misses)
    assert any("X25519MLKEM768" in m and "ML-KEM-1024" in m for m in misses)
    assert any("ECDSA P-384" in m and "ML-DSA-87" in m for m in misses)
    assert any("not trusted" in m for m in misses)
    assert pqctls._misses(pqctls.parse_s_client(MLDSA_OUTPUT), pqctls.PROFILES["cnsa2"]) == []


def test_hybrid_certificates_are_recognised():
    x9146 = b"\x30\x82" + bytes.fromhex("0603551d48") + b"\x00" * 8 + bytes.fromhex("0603551d49")
    assert pqctls._hybrid_kind(x9146).startswith("X9.146")
    assert pqctls._hybrid_kind(bytes.fromhex("06082b0601050507062e")) == "composite ML-DSA"
    assert pqctls._hybrid_kind(bytes.fromhex("060b6086480186fa6b50080101")) == "composite ML-DSA"
    assert pqctls._hybrid_kind(bytes.fromhex("06096086480165030403" + "13")) is None   # plain ML-DSA-87


def test_no_openssl_reports_why(monkeypatch, tmp_path):
    monkeypatch.setenv("VELOCE_OPENSSL", str(tmp_path / "missing"))
    monkeypatch.setattr(pqctls, "_candidates", lambda: [str(tmp_path / "missing")])
    found = pqctls.find_openssl(refresh=True)
    assert found["path"] is None and "3.5" in found["reason"]
    result = pqctls.check("localhost", 443)
    assert result == {"available": False, "reason": found["reason"]}
    pqctls.find_openssl(refresh=True)


def test_quick_probe_offers_cnsa_groups_and_ml_dsa():
    hello = tlsprobe.client_hello("example.com")
    for code in (0x11EC, 0x11ED, 0x0202):
        assert code.to_bytes(2, "big") in hello
    for code in (0x0904, 0x0905, 0x0906):
        assert code.to_bytes(2, "big") in hello
    assert {0x0202, 0x11ED} <= tlsprobe.PQ_GROUPS


def test_findings_carry_the_full_check():
    r = {"ok": True, "endpoint": "pq.example:443", "host": "pq.example", "port": 443, "checked_unix": 1,
         "tls_version": "TLS 1.3", "group": "SecP384r1MLKEM1024", "post_quantum": True,
         "certificate_key": "ML-DSA-87", "certificate_sha256": "sha256:00",
         "pqc_tls": {"available": True, "profile": "CNSA 2.0", "trust": "CA file root.pem",
                     "handshake": pqctls.parse_s_client(MLDSA_OUTPUT), "policy": {"pass": True, "reasons": []}}}
    found = tlsprobe.to_findings([r])
    assert found[0]["algorithm"] == "SecP384r1MLKEM1024 hybrid" and found[0]["classification"] == "pqc-ready"
    assert found[1]["classification"] == "pqc-ready"
    assert "signs with ML-DSA-87" in found[1]["detail"] and "CNSA 2.0: pass" in found[1]["detail"]


# ------------------------------------------------------------ desktop

def test_desktop_trust_settings(tmp_path, monkeypatch):
    from desktop import veloce_desktop
    monkeypatch.setattr(veloce_desktop, "_user_state_dir", lambda *_: tmp_path)
    monkeypatch.setenv("VELOCE_REPORT_DIR", str(tmp_path / "reports"))
    service = veloce_desktop.DesktopService("token")
    state = service.tls_state()
    assert state["profile"] == "cnsa2" and state["ca_file"] == ""
    assert state["profiles"]["cnsa2"] == "CNSA 2.0"
    assert state["pqc_tool"]["available"] is False            # VELOCE_PQC_TLS=0 in tests
    with pytest.raises(ValueError):
        service.set_tls_trust(ca_file=str(tmp_path / "nope.pem"))
    with pytest.raises(ValueError):
        service.set_tls_trust(profile="weak")
    ca = tmp_path / "root.pem"
    ca.write_text("-----BEGIN CERTIFICATE-----\n-----END CERTIFICATE-----\n")
    state = service.set_tls_trust(ca_file=str(ca), profile="nist-pqc")
    assert state["ca_file"] == str(ca) and state["profile"] == "nist-pqc"
    assert service.set_tls_trust(ca_file="")["ca_file"] == ""
    service.set_tls_trust(ca_file=str(ca))
    seen = {}
    monkeypatch.setattr(veloce_desktop.tlsprobe, "probe_all", lambda endpoints, **kw: seen.update(kw) or [])
    service.run_tls_check(["pq.example:443"])
    assert seen == {"ca_file": str(ca), "profile": "nist-pqc"}


# ------------------------------------------------------------ live

def _openssl():
    found = pqctls.find_openssl(refresh=True)
    if not found.get("path"):
        pytest.skip(found.get("reason"))
    return found["path"]


def _free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


@pytest.fixture(scope="module")
def pki(tmp_path_factory):
    openssl = _openssl()
    d = tmp_path_factory.mktemp("pki")
    run = lambda *a: subprocess.run([openssl, *a], cwd=d, check=True, capture_output=True)  # noqa: E731
    (d / "ext.cnf").write_text(
        "[ca]\nbasicConstraints=critical,CA:TRUE\nkeyUsage=critical,keyCertSign,cRLSign\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n"
        "[leaf]\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\n"
        "extendedKeyUsage=serverAuth\nsubjectAltName=DNS:localhost\n"
        "subjectKeyIdentifier=hash\nauthorityKeyIdentifier=keyid\n")

    def root(name, alg):
        run("genpkey", *alg, "-out", f"{name}.key")
        run("req", "-x509", "-new", "-key", f"{name}.key", "-subj", f"/O=Outside CA/CN={name}", "-days", "30",
            "-out", f"{name}.pem", "-addext", "basicConstraints=critical,CA:TRUE",
            "-addext", "keyUsage=critical,keyCertSign,cRLSign")

    def issued(name, alg, issuer, ext):
        run("genpkey", *alg, "-out", f"{name}.key")
        run("req", "-new", "-key", f"{name}.key", "-subj", f"/O=Outside CA/CN={name}", "-out", f"{name}.csr")
        run("x509", "-req", "-in", f"{name}.csr", "-CA", f"{issuer}.pem", "-CAkey", f"{issuer}.key",
            "-CAcreateserial", "-days", "30", "-extfile", "ext.cnf", "-extensions", ext, "-out", f"{name}.pem")

    mldsa = ["-algorithm", "ML-DSA-87"]
    ec = ["-algorithm", "EC", "-pkeyopt", "ec_paramgen_curve:P-384"]
    root("pq-root", mldsa)
    issued("pq-inter", mldsa, "pq-root", "ca")
    issued("pq-server", mldsa, "pq-inter", "leaf")
    root("ec-root", ec)
    issued("ec-server", ec, "ec-root", "leaf")
    return d


def _fresh_server(pki, *args):
    port = _free_port()
    p = subprocess.Popen([_openssl(), "s_server", "-accept", f"127.0.0.1:{port}", "-naccept", "2", "-quiet", *args],
                         cwd=pki, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.8)                  # no readiness probe: it would use up one of the two accepts
    return p, port


def test_live_cnsa_server_from_outside_ca_passes(pki):
    p, port = _fresh_server(pki, "-tls1_3", "-cert", "pq-server.pem", "-key", "pq-server.key",
                            "-cert_chain", "pq-inter.pem", "-groups", "MLKEM1024:SecP384r1MLKEM1024",
                            "-ciphersuites", "TLS_AES_256_GCM_SHA384")
    try:
        r = pqctls.check("localhost", port, ca_file=str(pki / "pq-root.pem"))
    finally:
        p.kill()
    seen = r["handshake"]
    assert seen["auth_post_quantum"] and seen["signature"] == "ML-DSA-87"
    assert seen["verified"] and len(seen["chain"]) == 2
    assert seen["chain"][1]["issuer"].endswith("CN=pq-root")
    assert r["policy"]["pass"], r["policy"]


def test_live_untrusted_chain_fails_policy(pki):
    p, port = _fresh_server(pki, "-tls1_3", "-cert", "pq-server.pem", "-key", "pq-server.key",
                            "-cert_chain", "pq-inter.pem", "-groups", "MLKEM1024")
    try:
        r = pqctls.check("localhost", port, ca_file=str(pki / "ec-root.pem"))   # the wrong CA
    finally:
        p.kill()
    assert r["handshake"]["auth_post_quantum"] and not r["handshake"]["verified"]
    assert not r["policy"]["pass"] and any("not trusted" in m for m in r["policy"]["reasons"])


def test_live_classical_server_fails_with_reasons(pki):
    p, port = _fresh_server(pki, "-cert", "ec-server.pem", "-key", "ec-server.key")
    try:
        r = pqctls.check("localhost", port, ca_file=str(pki / "ec-root.pem"))
    finally:
        p.kill()
    seen = r["handshake"]
    assert seen["connected"] and seen["verified"] and not seen["auth_post_quantum"]
    assert seen["signature"] == "ECDSA P-384"
    reasons = r["policy"]["reasons"]
    assert not r["policy"]["pass"]
    assert any("ECDSA P-384" in m and "ML-DSA-87" in m for m in reasons)


def test_quick_probe_x25519_share_is_a_valid_public_value():
    """Random 32 bytes have the top bit set half the time; RFC 7748 u-values
    are below 2^255 and strict servers (wolfSSL) refuse the rest."""
    for _ in range(200):
        u = tlsprobe._x25519_public_key()
        assert len(u) == 32 and u[31] < 0x80 and int.from_bytes(u, "little") > 1
    hello = tlsprobe.client_hello("example.com")
    old_groups = [0x11EC, 0x001D, 0x0017, 0x0018]
    assert tlsprobe.client_hello("example.com", groups=old_groups) != hello


def test_packager_bundles_openssl(tmp_path):
    import importlib.util
    spec = importlib.util.spec_from_file_location("build_desktop_release", ROOT / "scripts" / "build_desktop_release.py")
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    (tmp_path / "bin").mkdir()
    ossl = tmp_path / "ossl"
    ossl.mkdir()
    for name in ("openssl.exe", "libcrypto-3-x64.dll", "libssl-3-x64.dll"):
        (ossl / name).write_bytes(b"x")
    args = builder.pyinstaller_args(tmp_path, tmp_path / "dist", tmp_path / "work", "windows", "x86_64", ossl)
    bundled = [args[i + 1] for i, a in enumerate(args) if a == "--add-binary" and args[i + 1].endswith(os.pathsep + "openssl")]
    assert len(bundled) == 3
    assert not [a for a in builder.pyinstaller_args(tmp_path, tmp_path / "d", tmp_path / "w", "windows", "x86_64")
                if a.endswith(os.pathsep + "openssl")]


def test_cbom_knows_the_new_tls_names():
    from desktop.veloce_connect.cbom import _algorithm_properties, canonical_name
    for label, primitive in (("SecP384r1MLKEM1024 hybrid", "combiner"), ("SecP256r1MLKEM768 hybrid", "combiner"),
                             ("ML-KEM-1024", "kem"), ("ML-DSA-87", "signature"), ("ECDSA P-384", "pke")):
        assert _algorithm_properties(canonical_name(label))[0]["primitive"] == primitive, label
