"""External TLS check (Cloudflare A): does a server agree to post-quantum key
exchange? A fake TLS server answers the probe's ClientHello with a chosen
ServerHello, so every outcome is tested without the internet."""
import json
import socket
import ssl
import struct
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).parent))

from desktop.veloce_connect import tlsprobe  # noqa: E402
from desktop.veloce_connect.cbom import build_cbom, validate  # noqa: E402
from desktop.veloce_connect.model import load_run  # noqa: E402


# ------------------------------------------------------------ fake server

def _client_hello_key_shares(record: bytes):
    body = record[9:]                               # record header 5 + handshake header 4
    pos = 2 + 32
    pos += 1 + body[pos]                            # session id
    pos += 2 + struct.unpack("!H", body[pos:pos + 2])[0]
    pos += 1 + body[pos]                            # compression
    end = pos + 2 + struct.unpack("!H", body[pos:pos + 2])[0]
    pos += 2
    shares, sni = {}, None
    while pos < end:
        kind, length = struct.unpack("!HH", body[pos:pos + 4])
        data = body[pos + 4:pos + 4 + length]
        if kind == 0x0033:
            p = 2
            while p < len(data):
                group, size = struct.unpack("!HH", data[p:p + 4])
                shares[group] = data[p + 4:p + 4 + size]
                p += 4 + size
        if kind == 0x0000:
            sni = data[5:].decode()
        pos += 4 + length
    return shares, sni


def _ml_kem_key_is_valid(share: bytes) -> bool:
    """The FIPS 203 encapsulation-key check a real server runs."""
    if len(share) != 1216:
        return False
    t = share[:1152]
    for i in range(0, len(t), 3):
        a = t[i] | ((t[i + 1] & 0x0F) << 8)
        b = (t[i + 1] >> 4) | (t[i + 2] << 4)
        if a >= 3329 or b >= 3329:
            return False
    return True


def _server_hello(version=0x0304, group=0x11EC, hrr=False):
    random = tlsprobe._HRR_RANDOM if hrr else b"\x11" * 32
    exts = b""
    if version == 0x0304:
        exts += struct.pack("!HHH", 0x002B, 2, 0x0304)
        share = struct.pack("!H", group) if hrr else struct.pack("!HH", group, 32) + b"\x22" * 32
        exts += struct.pack("!HH", 0x0033, len(share)) + share
    body = b"\x03\x03" + random + b"\x20" + b"\x33" * 32 + struct.pack("!H", 0x1301) + b"\x00"
    body += struct.pack("!H", len(exts)) + exts
    hs = b"\x02" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def _recv(conn, n):
    data = b""
    while len(data) < n:
        chunk = conn.recv(n - len(data))
        if not chunk:
            break
        data += chunk
    return data


class FakeTls:
    """Answers one ClientHello per connection with `reply(shares)`."""

    def __init__(self, reply):
        self.reply = reply
        self.seen = []
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(8)
        self.port = self.sock.getsockname()[1]
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                try:
                    head = _recv(conn, 5)
                    rest = _recv(conn, struct.unpack("!H", head[3:5])[0])
                except (OSError, struct.error):
                    continue
                if head[:1] != b"\x16":
                    continue
                shares, sni = _client_hello_key_shares(head + rest)
                self.seen.append((shares, sni))
                try:
                    conn.sendall(self.reply(shares))
                except OSError:
                    pass

    def close(self):
        self.sock.close()


@pytest.fixture()
def fake():
    servers = []

    def make(reply):
        server = FakeTls(reply)
        servers.append(server)
        return server
    yield make
    for server in servers:
        server.close()


# ------------------------------------------------------------------ tests

def test_endpoint_parsing():
    assert tlsprobe.parse_endpoint("www.Example.com") == ("www.example.com", 443)
    assert tlsprobe.parse_endpoint("https://example.com/login?x=1") == ("example.com", 443)
    assert tlsprobe.parse_endpoint("example.com:8443") == ("example.com", 8443)
    assert tlsprobe.parse_endpoint("10.0.0.5:443") == ("10.0.0.5", 443)
    assert tlsprobe.parse_endpoint("[2001:db8::1]:8443") == ("2001:db8::1", 8443)
    assert tlsprobe.endpoint_label("example.com", 443) == "example.com"
    assert tlsprobe.endpoint_label("2001:db8::1", 8443) == "[2001:db8::1]:8443"
    for bad in ("", "exa mple.com", "example.com:99999", "user@example.com", "-bad.com", "a:b:c"):
        with pytest.raises(ValueError):
            tlsprobe.parse_endpoint(bad)


def test_the_probe_offers_a_valid_ml_kem_key_and_reads_a_post_quantum_answer(fake):
    server = fake(lambda shares: _server_hello(group=0x11EC))
    result = tlsprobe.probe(f"localhost:{server.port}", timeout=3)
    assert result["ok"] and result["post_quantum"] is True
    assert result["tls_version"] == "TLS 1.3" and result["group"] == "X25519MLKEM768"
    shares, sni = server.seen[0]
    assert _ml_kem_key_is_valid(shares[0x11EC]) and len(shares[0x001D]) == 32
    assert sni == "localhost"
    found = tlsprobe.to_findings([result])
    assert found[0]["classification"] == "pqc-ready" and found[0]["algorithm"] == "X25519MLKEM768 hybrid"


def test_classical_answers_are_quantum_vulnerable(fake):
    x25519 = fake(lambda shares: _server_hello(group=0x001D))
    retry = fake(lambda shares: _server_hello(group=0x0017, hrr=True))     # asks for P-256 instead
    tls12 = fake(lambda shares: _server_hello(version=0x0303))
    refuse = fake(lambda shares: b"\x15\x03\x03\x00\x02\x02\x28")          # handshake failure alert
    results = tlsprobe.probe_all([f"127.0.0.1:{s.port}" for s in (x25519, retry, tls12, refuse)], timeout=3)
    assert [(r.get("tls_version"), r.get("group"), r.get("post_quantum")) for r in results[:3]] == [
        ("TLS 1.3", "X25519", False), ("TLS 1.3", "secp256r1", False), ("TLS 1.2", None, False)]
    assert results[3]["ok"] is False and "handshake failure" in results[3]["error"]
    found = tlsprobe.to_findings(results)
    assert [f["algorithm"] for f in found] == ["X25519", "ECDH", "ECDH"]
    assert all(f["classification"] == "quantum-vulnerable" and f["priority"] == "P1" for f in found)
    assert "offered X25519MLKEM768, the server chose X25519" in found[0]["detail"]


def test_unreachable_endpoints_are_reported_not_raised():
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    closed = tlsprobe.probe(f"127.0.0.1:{port}", timeout=2)
    assert closed["ok"] is False and closed["error"]
    assert tlsprobe.probe("bad host name")["error"]
    assert tlsprobe.to_findings([closed]) == []


def test_certificate_key_types():
    rsa = bytes.fromhex("06092A864886F70D010101")
    p256 = bytes.fromhex("06072A8648CE3D0201") + bytes.fromhex("06082A8648CE3D030107")
    mldsa = bytes.fromhex("0609608648016503040312")
    assert tlsprobe.certificate_key(b"\x30" + rsa) == "RSA"
    assert tlsprobe.certificate_key(b"\x30" + p256) == "ECDSA/ECDH P-256"
    assert tlsprobe.certificate_key(b"\x30" + mldsa) == "ML-DSA-65"


def test_real_tls_server_and_certificate(tmp_path):
    """A real TLS 1.3 server (Python's OpenSSL): classical key exchange and
    the certificate's key type, read from the certificate itself."""
    crypto = pytest.importorskip("cryptography.x509")
    import datetime
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec
    from cryptography.x509.oid import NameOID

    key = ec.generate_private_key(ec.SECP256R1())
    name = crypto.Name([crypto.NameAttribute(NameOID.COMMON_NAME, "localhost")])
    now = datetime.datetime.now(datetime.timezone.utc)
    cert = (crypto.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=1))
            .sign(key, hashes.SHA256()))
    (tmp_path / "c.pem").write_bytes(cert.public_bytes(serialization.Encoding.PEM))
    (tmp_path / "k.pem").write_bytes(key.private_bytes(serialization.Encoding.PEM, serialization.PrivateFormat.PKCS8,
                                                       serialization.NoEncryption()))
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(tmp_path / "c.pem", tmp_path / "k.pem")
    listener = socket.socket()
    listener.bind(("127.0.0.1", 0))
    listener.listen(4)
    port = listener.getsockname()[1]

    def serve():
        for _ in range(2):
            try:
                conn, _ = listener.accept()
            except OSError:
                return
            try:
                with context.wrap_socket(conn, server_side=True) as tls:
                    tls.recv(1)
            except (OSError, ssl.SSLError):
                pass
    threading.Thread(target=serve, daemon=True).start()
    try:
        result = tlsprobe.probe(f"127.0.0.1:{port}", timeout=3)
    finally:
        listener.close()
    assert result["ok"] and result["tls_version"] in ("TLS 1.3", "TLS 1.2")
    if ssl.OPENSSL_VERSION_INFO < (3, 5):             # no ML-KEM before OpenSSL 3.5
        assert result["post_quantum"] is False
    assert result["certificate_key"] == "ECDSA/ECDH P-256"
    assert result["certificate_sha256"].startswith("sha256:")


def test_findings_go_into_a_valid_cbom(tmp_path, fake):
    pq = fake(lambda shares: _server_hello(group=0x11EC))
    old = fake(lambda shares: _server_hello(group=0x001D))
    results = tlsprobe.probe_all([f"localhost:{pq.port}", f"localhost:{old.port}"], timeout=3)
    results[1].update(certificate_key="RSA", certificate_sha256="sha256:" + "cd" * 32)
    report = tmp_path / "r"
    report.mkdir()
    (report / "findings.json").write_text(json.dumps({
        "format": "veloce-qsearch-findings/1", "generated_unix": 1796600000,
        "findings": tlsprobe.to_findings(results)}))
    run = load_run(report, host="h")
    assert {f.location for f in run.findings} == {f"tls://localhost:{pq.port}", f"tls://localhost:{old.port}"}
    cbom = build_cbom(run)
    assert validate(cbom)[0] == "valid"
    names = {c["name"] for c in cbom["components"]}
    assert {"X25519MLKEM768", "X25519", "RSA", "certificate@" + "cd" * 8} <= names
