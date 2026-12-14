"""Network discovery: the range scan (netscan) and the traffic reader
(netcapture), from captures built here byte by byte, and their way into a
scan's report and CBOM."""

import json
import socket
import struct
import sys
import threading
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(ROOT / "tests"))

from desktop.veloce_connect import netcapture, netscan, tlsprobe  # noqa: E402
from test_tls_check import FakeTls, _server_hello  # noqa: E402


# ------------------------------------------------------ capture building

def _ipv4(src, dst, payload):
    header = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(payload), 1, 0, 64, 6, 0,
                         socket.inet_aton(src), socket.inet_aton(dst))
    return header + payload


def _tcp(sport, dport, seq, flags, data=b""):
    return struct.pack("!HHIIBBHHH", sport, dport, seq, 0, 5 << 4, flags, 65535, 0, 0) + data


def _frame(src, dst, sport, dport, seq, flags, data=b""):
    return b"\x00" * 12 + b"\x08\x00" + _ipv4(src, dst, _tcp(sport, dport, seq, flags, data))


def _connection(client, server, cport, sport, c_data, s_data, split=None):
    """Frames of one TCP connection: SYN, SYN-ACK, then the data, the client's
    data optionally split in two segments sent in reverse order."""
    frames = [_frame(client, server, cport, sport, 1000, 0x02),
              _frame(server, client, sport, cport, 5000, 0x12)]
    if split:
        frames.append(_frame(client, server, cport, sport, 1001 + split, 0x18, c_data[split:]))
        frames.append(_frame(client, server, cport, sport, 1001, 0x18, c_data[:split]))
    else:
        frames.append(_frame(client, server, cport, sport, 1001, 0x18, c_data))
    frames.append(_frame(server, client, sport, cport, 5001, 0x18, s_data))
    frames.append(_frame(server, client, sport, cport, 5001, 0x18, s_data))   # a duplicate, as pktmon writes
    return frames


def _pcap(frames):
    out = struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1)
    for i, f in enumerate(frames):
        out += struct.pack("<IIII", 1797000000 + i, 0, len(f), len(f)) + f
    return out


def _pcapng(frames):
    def block(kind, body):
        body += b"\x00" * ((4 - len(body) % 4) % 4)
        return struct.pack("<II", kind, len(body) + 12) + body + struct.pack("<I", len(body) + 12)
    out = block(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    out += block(1, struct.pack("<HHI", 1, 0, 65535))
    for i, f in enumerate(frames):
        ts = (1797000000 + i) * 1_000_000
        out += block(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(f), len(f)) + f)
    return out


def _cert_message(der):
    entry = len(der).to_bytes(3, "big") + der + b"\x00\x00"
    body = (len(entry)).to_bytes(3, "big") + entry
    return b"\x0b" + len(body).to_bytes(3, "big") + body


def _tls12_server(der, curve=0x0017):
    hello = (b"\x03\x03" + b"\x11" * 32 + b"\x00" + struct.pack("!H", 0xC02F) + b"\x00" + b"\x00\x00")
    hs = b"\x02" + len(hello).to_bytes(3, "big") + hello
    hs += _cert_message(der)
    ske = b"\x03" + struct.pack("!H", curve) + b"\x41" + b"\x04" * 65 + b"\x04\x01\x00\x02\xaa\xbb"
    hs += b"\x0c" + len(ske).to_bytes(3, "big") + ske
    hs += b"\x0e\x00\x00\x00"
    return b"\x16\x03\x03" + struct.pack("!H", len(hs)) + hs


def _kexinit(kex, host_keys):
    lists = [kex, host_keys, ["aes256-gcm@openssh.com"], ["aes256-gcm@openssh.com"],
             ["hmac-sha2-256"], ["hmac-sha2-256"], ["none"], ["none"], [], []]
    payload = b"\x14" + b"\x00" * 16
    for names in lists:
        text = ",".join(names).encode()
        payload += struct.pack("!I", len(text)) + text
    payload += b"\x00" + b"\x00\x00\x00\x00"
    padding = 8 - (len(payload) + 5) % 8 + 8
    return struct.pack("!IB", len(payload) + padding + 1, padding) + payload + b"\x00" * padding


def _der_certificate():
    pytest.importorskip("cryptography")
    from cryptography import x509
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import rsa
    from cryptography.x509.oid import NameOID
    import datetime
    key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    name = x509.Name([x509.NameAttribute(NameOID.COMMON_NAME, "legacy.example.mil")])
    now = datetime.datetime(2026, 1, 1)
    cert = (x509.CertificateBuilder().subject_name(name).issuer_name(name).public_key(key.public_key())
            .serial_number(1).not_valid_before(now).not_valid_after(now + datetime.timedelta(days=30))
            .sign(key, hashes.SHA256()))
    from cryptography.hazmat.primitives.serialization import Encoding
    return cert.public_bytes(Encoding.DER)


@pytest.fixture(scope="module")
def frames():
    pq_hello = tlsprobe.client_hello("pq.example.mil")
    old_hello = tlsprobe.client_hello("old.example.mil", groups=[0x001D, 0x0017])
    f = []
    f += _connection("10.0.0.5", "10.0.0.10", 50001, 443, pq_hello, _server_hello(group=0x11EC), split=200)
    f += _connection("10.0.0.6", "10.0.0.10", 50002, 443, tlsprobe.client_hello("pq.example.mil"),
                     _server_hello(group=0x11EC))
    f += _connection("10.0.0.5", "10.0.0.11", 50003, 443, tlsprobe.client_hello("classic.example.mil"),
                     _server_hello(group=0x0017))
    f += _connection("10.0.0.7", "10.0.0.12", 50004, 8443, old_hello, _tls12_server(_der_certificate()))
    f += _connection("10.0.0.5", "10.0.0.20", 50005, 22,
                     b"SSH-2.0-OpenSSH_10.0\r\n" + _kexinit(["mlkem768x25519-sha256", "curve25519-sha256",
                                                             "ext-info-c"], ["ssh-ed25519", "rsa-sha2-512"]),
                     b"SSH-2.0-OpenSSH_9.6\r\n" + _kexinit(["curve25519-sha256", "ecdh-sha2-nistp256"],
                                                           ["rsa-sha2-512", "ssh-ed25519"]))
    f.append(_frame("10.0.0.5", "10.0.0.30", 50006, 80, 1, 0x18, b"GET / HTTP/1.1\r\n\r\n"))   # ignored
    return f


@pytest.mark.parametrize("writer", [_pcap, _pcapng])
def test_a_capture_shows_what_each_connection_agreed(tmp_path, frames, writer):
    path = tmp_path / "traffic.cap"
    path.write_bytes(writer(frames))
    analysis = netcapture.analyze(path)
    assert analysis["packets"] == len(frames)
    summary = netcapture.summarize(analysis)
    servers = {(s["protocol"], s["name"] or s["server_ip"]): s for s in summary["servers"]}
    pq = servers[("tls", "pq.example.mil")]
    assert pq["agreed"] == {"X25519MLKEM768": 2} and pq["clients"] == 2      # reassembled out of order
    assert servers[("tls", "classic.example.mil")]["agreed"] == {"secp256r1": 1}
    legacy = servers[("tls", "old.example.mil")]
    assert legacy["agreed"] == {"secp256r1": 1} and legacy["versions"] == ["TLS 1.2"]
    assert legacy["certificate"]["key"] == "RSA-2048"
    assert "legacy.example.mil" in legacy["certificate"]["subject"]
    ssh = servers[("ssh", "10.0.0.20")]
    assert ssh["agreed"] == {"curve25519-sha256": 1}        # the server offers no post-quantum exchange
    assert ssh["host_key"] == {"ssh-ed25519": 1}             # first client choice the server has
    assert [c["client_ip"] for c in summary["classical_clients"]] == ["10.0.0.7"]

    findings = netcapture.to_findings(summary)
    by = {(f["asset"], f["cryptographic_service"].split(" (")[0]): f for f in findings}
    assert by[("tls://pq.example.mil (10.0.0.10:443)", "key establishment")]["classification"] == "pqc-ready"
    classic = by[("tls://classic.example.mil (10.0.0.11:443)", "key establishment")]
    assert classic["classification"] == "quantum-vulnerable" and classic["priority"] == "P1"
    assert "this server is the one to upgrade" in classic["detail"]
    old = by[("tls://old.example.mil (10.0.0.12:8443)", "key establishment")]
    assert "upgrade the clients first" in old["detail"]
    assert by[("tls://old.example.mil (10.0.0.12:8443)", "authentication")]["algorithm"] == "RSA-2048"
    assert by[("ssh://10.0.0.20:22", "key establishment")]["algorithm"] == "X25519"
    assert by[("ssh://10.0.0.20:22", "authentication")]["algorithm"] == "Ed25519"
    assert by[("tls-client://10.0.0.7", "key establishment")]["classification"] == "quantum-vulnerable"
    assert all(f["collector"] == "network-traffic" for f in findings)


def test_not_a_capture_is_refused(tmp_path):
    bad = tmp_path / "notes.txt"
    bad.write_text("hello")
    with pytest.raises(netcapture.CaptureError):
        netcapture.analyze(bad)


def test_ssh_names():
    assert netcapture.ssh_kex_label("mlkem768x25519-sha256") == "X25519MLKEM768 hybrid"
    assert netcapture.ssh_kex_label("sntrup761x25519-sha512@openssh.com") == "sntrup761x25519 hybrid"
    assert netcapture.ssh_kex_label("diffie-hellman-group14-sha256") == "DH-2048"
    assert netcapture.ssh_kex_label("ecdh-sha2-nistp384") == "ECDSA/ECDH P-384"
    assert netcapture.ssh_kex_label("gss-curve25519-sha256-toWM5Slw5Ew8Mqkay+al2g==") == "X25519"
    assert netcapture.ssh_host_key_label("ssh-ed25519-cert-v01@openssh.com") == "Ed25519"
    assert netcapture.ssh_host_key_label("rsa-sha2-512") == "RSA"
    assert netcapture.ssh_agree(["a", "b", "c"], ["c", "b"]) == "b"


# ------------------------------------------------------------ range scan

def test_targets_and_ports():
    assert netscan.parse_targets("10.0.0.0/30, 10.0.1.5-7 host.example.mil") == [
        "10.0.0.1", "10.0.0.2", "10.0.1.5", "10.0.1.6", "10.0.1.7", "host.example.mil"]
    for bad in ["10.0.0.0/8", "10.0.0.9-2", "bad_name!"]:
        with pytest.raises(ValueError):
            netscan.parse_targets(bad)
    assert netscan.parse_ports("443, 22 8440-8442") == [443, 22, 8440, 8441, 8442]
    for bad in ["", "0", "70000", "1-500"]:
        with pytest.raises(ValueError):
            netscan.parse_ports(bad)


class FakeSsh:
    def __init__(self, kex):
        self.sock = socket.socket()
        self.sock.bind(("127.0.0.1", 0))
        self.sock.listen(4)
        self.port = self.sock.getsockname()[1]
        self.kex = kex
        threading.Thread(target=self._serve, daemon=True).start()

    def _serve(self):
        while True:
            try:
                conn, _ = self.sock.accept()
            except OSError:
                return
            with conn:
                try:
                    conn.sendall(b"SSH-2.0-OpenSSH_10.0\r\n" + _kexinit(self.kex, ["ssh-ed25519", "rsa-sha2-512"]))
                    conn.settimeout(2)
                    conn.recv(100)
                except OSError:
                    pass

    def close(self):
        self.sock.close()


def test_a_range_scan_finds_tls_and_ssh_servers():
    pq = FakeTls(lambda shares: _server_hello(group=0x11EC))
    old = FakeTls(lambda shares: _server_hello(group=0x001D))
    ssh_pq = FakeSsh(["mlkem768x25519-sha256", "curve25519-sha256"])
    ssh_old = FakeSsh(["curve25519-sha256", "diffie-hellman-group14-sha256"])
    closed = socket.socket()
    closed.bind(("127.0.0.1", 0))
    closed_port = closed.getsockname()[1]
    closed.close()
    try:
        result = netscan.scan(["127.0.0.1"], [pq.port, old.port, ssh_pq.port, ssh_old.port, closed_port])
    finally:
        for server in (pq, old, ssh_pq, ssh_old):
            server.close() if hasattr(server, "close") else None
    by_port = {r["port"]: r for r in result["services"]}
    assert closed_port not in by_port
    assert by_port[pq.port]["protocol"] == "tls" and by_port[pq.port]["post_quantum"] is True
    assert by_port[old.port]["group"] == "X25519" and by_port[old.port]["post_quantum"] is False
    assert by_port[ssh_pq.port]["agreed_kex"] == "mlkem768x25519-sha256"
    assert by_port[ssh_old.port]["post_quantum"] is False
    findings = netscan.to_findings(result)
    kex = {f["asset"]: f for f in findings if f["cryptographic_service"].startswith("key establishment")}
    assert kex[f"tls://127.0.0.1:{pq.port}"]["classification"] == "pqc-ready"
    assert kex[f"tls://127.0.0.1:{old.port}"]["classification"] == "quantum-vulnerable"
    assert kex[f"ssh://127.0.0.1:{ssh_pq.port}"]["algorithm"] == "X25519MLKEM768 hybrid"
    assert kex[f"ssh://127.0.0.1:{ssh_old.port}"]["algorithm"] == "X25519"
    hosts = [f for f in findings if f["asset"] == f"ssh://127.0.0.1:{ssh_pq.port}"
             and f["cryptographic_service"].startswith("authentication")]
    assert sorted(f["algorithm"] for f in hosts) == ["Ed25519", "RSA"]
    assert all(f["collector"] == "network-scan" for f in findings)


# -------------------------------------------------- into the scan report

from test_desktop_schedule import (QSEARCH_BIN, _activate, _scan, desktop, needs_qsearch,  # noqa: E402,F401
                                   project, veloce_desktop)


@needs_qsearch
def test_network_results_go_into_the_report_and_cbom(desktop, project, tmp_path, frames):  # noqa: F811
    _activate(desktop)
    veloce_desktop._write_private_json(desktop._settings_path(), {"watch_folders": [str(project)]})
    capture = tmp_path / "traffic.pcapng"
    capture.write_bytes(_pcapng(frames))
    desktop._analyze_capture(capture, "capture file traffic.pcapng", 1797000000, None)
    pq = FakeTls(lambda shares: _server_hello(group=0x11EC))
    try:
        desktop.set_network_settings(targets="127.0.0.1", ports=str(pq.port), with_scan=True)
        result = _scan(desktop)
    finally:
        pq.close()
    report = Path(result["output"])
    stored = json.loads((report / "network-discovery.json").read_text())
    assert stored["range"]["services"][0]["post_quantum"] is True
    assert len(stored["traffic"]["servers"]) == 4
    findings = json.loads((report / "findings.json").read_text())["findings"]
    collectors = {f["collector"] for f in findings}
    assert {"network-scan", "network-traffic"} <= collectors
    summary = (report / "scan-summary.txt").read_text()
    assert "Network range scan" in summary and f"127.0.0.1:{pq.port}: TLS 1.3, key exchange X25519MLKEM768 (post-quantum)" in summary
    assert "Network traffic (capture file traffic.pcapng" in summary and "no packets were kept" in summary
    cbom = json.loads((report / "cbom.cdx.json").read_text())
    names = {c["name"] for c in cbom["components"]}
    assert "X25519MLKEM768" in names and "RSA-2048" in names
    primitives = [c["cryptoProperties"].get("algorithmProperties", {}).get("primitive")
                  for c in cbom["components"] if c.get("cryptoProperties", {}).get("assetType") == "algorithm"]
    assert "unknown" not in primitives


def test_network_settings_are_checked(desktop):  # noqa: F811
    with pytest.raises(ValueError):
        desktop.set_network_settings(targets="10.0.0.0/8")
    with pytest.raises(ValueError):
        desktop.set_network_settings(ports="99999")
    state = desktop.set_network_settings(targets="10.0.0.0/30", ports="443 22", with_scan=False)
    assert state["settings"] == {"targets": "10.0.0.0/30", "ports": "443, 22", "with_scan": False, "own": ""}
    assert desktop.set_network_settings(own="disa.mil  10.0.0.0/8")["settings"]["own"] == "disa.mil, 10.0.0.0/8"
    with pytest.raises(ValueError):
        desktop.set_network_settings(own="bad name!")
    with pytest.raises(ValueError):
        desktop.start_capture(7)
    with pytest.raises(ValueError):
        desktop.analyze_capture_file(str(Path(__file__)))   # not a capture


# ---------------------------------------------- Windows capture (pktmon)

def _fake_windows(monkeypatch, frames, returncode=0, stderr=""):
    calls = []

    def run(command, **kwargs):
        calls.append(command)
        script = Path(next(a for a in command if a.endswith(".ps1")) if "-File" in command else
                      command[-1].split("'\"")[1].split("\"'")[0])
        workdir = script.parent
        if returncode == 0:
            (workdir / "capture.pcapng").write_bytes(_pcapng(frames))
        return type("Done", (), {"returncode": returncode, "stdout": "", "stderr": stderr})()
    monkeypatch.setattr(netcapture.platform, "system", lambda: "Windows")
    monkeypatch.setattr(netcapture, "shutil_which", lambda name: "C:\\Windows\\System32\\pktmon.exe")
    monkeypatch.setattr(netcapture, "_windows_admin", lambda: False)
    monkeypatch.setattr(netcapture.subprocess, "run", run)
    return calls


def test_windows_capture_asks_for_administrator_approval_once(monkeypatch, tmp_path, frames):
    calls = _fake_windows(monkeypatch, frames)
    out = netcapture.capture(30, tmp_path / "cap", tmp_path / "cap" / "stop")
    assert out.name == "capture.pcapng" and out.is_file()
    assert len(calls) == 1 and "-Verb RunAs" in calls[0][-1]       # one UAC prompt for the whole capture
    script = (tmp_path / "cap" / "capture.ps1").read_text(encoding="utf-8-sig")
    assert "pktmon start --capture --comp nics --pkt-size 0" in script and "pktmon etl2pcap" in script
    assert "$seconds = 30" in script and "Test-Path -LiteralPath $stop" in script
    assert netcapture.summarize(netcapture.analyze(out))["connections"] == 5


def test_windows_capture_declined(monkeypatch, tmp_path, frames):
    _fake_windows(monkeypatch, frames, returncode=1, stderr="Start-Process : This command cannot be run due "
                  "to the error: The operation was canceled by the user.")
    with pytest.raises(netcapture.CaptureCancelled):
        netcapture.capture(30, tmp_path / "cap", tmp_path / "cap" / "stop")


def test_wifi_frames(tmp_path):
    hello = tlsprobe.client_hello("wifi.example.mil")
    ip = _ipv4("10.0.0.5", "10.0.0.10", _tcp(50001, 443, 1001, 0x18, hello))
    dot11 = b"\x88\x01" + b"\x00" * 22 + b"\x00\x00" + b"\xaa\xaa\x03\x00\x00\x00\x08\x00" + ip   # QoS data
    radiotap = b"\x00\x00\x08\x00\x00\x00\x00\x00" + dot11
    assert netcapture._ip_payload(105, dot11) == ip
    assert netcapture._ip_payload(127, radiotap) == ip


# ------------------------------------------------------------------ QUIC

def test_quic_initial_keys_match_rfc_9001_appendix_a():
    dcid = bytes.fromhex("8394c8f03e515708")
    assert [k.hex() for k in netcapture.quic_initial_keys(1, dcid, server=False)] == [
        "1f369613dd76d5467730efcbe3b1a22d", "fa044b2f42a3fd3b46fb255c", "9f50449e04a0e810283a1e9933adedd2"]
    assert [k.hex() for k in netcapture.quic_initial_keys(1, dcid, server=True)] == [
        "cf3a5331653c364c88f0f379b6067e37", "0ac1493ca1905853b0bba03e", "c206b8d9b9f0f37644430b490eeaa314"]


def test_builtin_aes_matches_fips_197():
    key = bytes.fromhex("000102030405060708090a0b0c0d0e0f")
    assert netcapture._AES128(key).encrypt(bytes.fromhex("00112233445566778899aabbccddeeff")).hex() == \
        "69c4e0d86a7b0430d8cdb78070b4c55a"


def _quic_initial(dcid, scid, crypto, offset, server, pn=0):
    """One protected QUIC v1 Initial packet carrying a CRYPTO frame (RFC 9001 5)."""
    from cryptography.hazmat.primitives.ciphers import Cipher, algorithms, modes
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    key, iv, hp = netcapture.quic_initial_keys(1, dcid if not server else server, server=bool(server))

    def varint(v):
        return struct.pack("!H", 0x4000 | v) if v >= 64 else bytes([v])
    frame = b"\x06" + varint(offset) + varint(len(crypto)) + crypto
    plain = frame + b"\x00" * max(0, 1162 - len(frame))          # padded, as clients must
    first = 0xC0 | 0x01                                          # Initial, 2-byte packet number
    head = bytes([first]) + struct.pack("!I", 1) + bytes([len(dcid)]) + dcid + bytes([len(scid)]) + scid
    head += (b"\x00" if server else b"\x00")                     # no token
    length = 2 + len(plain) + 16
    head += struct.pack("!H", 0x4000 | length) + struct.pack("!H", pn)
    nonce = bytes(a ^ b for a, b in zip(iv, pn.to_bytes(12, "big")))
    sealed = AESGCM(key).encrypt(nonce, plain, head)
    pn_offset = len(head) - 2
    sample = sealed[2:18]
    enc = Cipher(algorithms.AES(hp), modes.ECB()).encryptor()
    mask = enc.update(sample) + enc.finalize()
    out = bytearray(head + sealed)
    out[0] ^= mask[0] & 0x0F
    out[pn_offset] ^= mask[1]
    out[pn_offset + 1] ^= mask[2]
    return bytes(out)


def _udp_frame(src, dst, sport, dport, payload):
    udp = struct.pack("!HHHH", sport, dport, 8 + len(payload), 0) + payload
    ip = struct.pack("!BBHHHBBH4s4s", 0x45, 0, 20 + len(udp), 1, 0, 64, 17, 0,
                     socket.inet_aton(src), socket.inet_aton(dst)) + udp
    return b"\x00" * 12 + b"\x08\x00" + ip


def test_quic_handshakes_are_read(tmp_path):
    pytest.importorskip("cryptography")
    odcid, scid, server_cid = bytes.fromhex("8394c8f03e515708"), b"\x11" * 8, b"\x22" * 8
    hello = tlsprobe.client_hello("www.youtube.com")[5:]                 # QUIC carries no record layer
    server_hello = _server_hello(group=0x11EC)[5:]
    half = 600                                                           # split over two Initials, out of order
    frames = [
        _udp_frame("10.0.0.5", "142.250.1.1", 55000, 443, _quic_initial(odcid, scid, hello[half:], half, None, 1)),
        _udp_frame("10.0.0.5", "142.250.1.1", 55000, 443, _quic_initial(odcid, scid, hello[:half], 0, None, 0)),
        # The server answers to the client's id, with keys from the client's original id.
        _udp_frame("142.250.1.1", "10.0.0.5", 443, 55000, _quic_initial(scid, server_cid, server_hello, 0, odcid)),
        _udp_frame("10.0.0.5", "142.250.1.1", 55000, 443, b"\x40" + b"\x00" * 40),   # 1-RTT: not read
    ]
    path = tmp_path / "quic.pcap"
    path.write_bytes(_pcap(frames))
    analysis = netcapture.analyze(path)
    assert analysis["diagnostics"]["quic_connections"] == 1
    summary = netcapture.summarize(analysis)
    server = summary["servers"][0]
    assert (server["name"], server["port"], server["agreed"]) == ("www.youtube.com", 443, {"X25519MLKEM768": 1})
    assert server["versions"] == ["TLS 1.3 (QUIC)"]
    finding = netcapture.to_findings(summary)[0]
    assert finding["classification"] == "pqc-ready" and finding["asset"] == "tls://www.youtube.com (142.250.1.1:443)"


def test_an_empty_capture_explains_itself(tmp_path):
    path = tmp_path / "empty.pcap"
    path.write_bytes(_pcap([_frame("10.0.0.5", "10.0.0.30", 50006, 80, 1, 0x18, b"GET / HTTP/1.1\r\n\r\n")]))
    summary = netcapture.summarize(netcapture.analyze(path))
    assert summary["connections"] == 0
    assert "1 TCP" in summary["note"] and "no new TLS, QUIC or SSH connection" in summary["note"]


def test_pktmon_wifi_frames_labelled_as_ethernet(tmp_path):
    """Windows pktmon writes Wi-Fi (802.11) frames under the Ethernet link type."""
    hello = tlsprobe.client_hello("github.com", groups=[0x001D, 0x0017])
    def wifi(src, dst, sport, dport, seq, flags, data=b""):
        ip = _ipv4(src, dst, _tcp(sport, dport, seq, flags, data))
        return b"\x08\x01" + b"\x00" * 22 + b"\xaa\xaa\x03\x00\x00\x00\x08\x00" + ip
    frames = [wifi("192.168.1.6", "140.82.112.3", 50001, 443, 1000, 0x02),
              wifi("192.168.1.6", "140.82.112.3", 50001, 443, 1001, 0x18, hello),
              wifi("140.82.112.3", "192.168.1.6", 443, 50001, 5001, 0x18, _server_hello(group=0x001D))]
    path = tmp_path / "pktmon.pcapng"
    path.write_bytes(_pcapng(frames))                       # link type 1, as pktmon writes it
    summary = netcapture.summarize(netcapture.analyze(path))
    assert [(s["name"], s["agreed"]) for s in summary["servers"]] == [("github.com", {"X25519": 1})]


# ------------------------------ your organization's servers vs external

def test_sites_follow_the_public_suffix_list():
    from desktop.veloce_connect.publicsuffix import site
    assert site("www.google.co.in") == "google.co.in"
    assert site("aax-eu.amazon-adsystem.com") == "amazon-adsystem.com"
    assert site("foo.github.io") == "foo.github.io"            # a private suffix: each user is a site
    assert site("city.kawasaki.jp") == "city.kawasaki.jp"      # an exception rule
    assert site("10.0.0.5") == "10.0.0.5"


def test_external_servers_are_listed_not_counted(tmp_path, frames):
    path = tmp_path / "traffic.pcap"
    path.write_bytes(_pcap(frames))
    summary = netcapture.summarize(netcapture.analyze(path))
    domains, networks = netcapture.parse_own("example.mil 10.0.0.11/32")
    own = lambda s: netcapture.is_own(s, domains, networks)
    # The capture's servers are on 10.0.0.x, a private network: all yours.
    assert all(own(s) for s in summary["servers"])
    public = dict(summary, servers=[dict(s, server_ip="142.250.1.1") for s in summary["servers"]])
    findings = netcapture.to_findings(public, own=own)
    by_asset = {}
    for f in findings:
        by_asset.setdefault(f["asset"], set()).add(f["classification"])
    assert by_asset["tls://pq.example.mil (142.250.1.1:443)"] == {"pqc-ready"}           # under example.mil
    assert by_asset["tls://classic.example.mil (142.250.1.1:443)"] == {"quantum-vulnerable"}
    assert by_asset["ssh://142.250.1.1:22"] == {"context"}                                 # external
    assert all("external server" in f["detail"] for f in findings if f["classification"] == "context")
    assert by_asset["tls-client://10.0.0.7"] == {"quantum-vulnerable"}                     # this computer counts
    with pytest.raises(ValueError):
        netcapture.parse_own("not a domain!")
