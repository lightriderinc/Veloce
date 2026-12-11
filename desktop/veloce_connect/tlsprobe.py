"""External TLS check: does a server agree to post-quantum key exchange?

The probe sends one TLS 1.3 ClientHello that offers the hybrid group
X25519MLKEM768 (as Chrome, Firefox and Cloudflare do) next to the classical
groups, reads the ServerHello and records the group the server picked.
It never completes the handshake and sends no application data.

A second, ordinary TLS connection reads the server certificate to record its
public-key algorithm (RSA or EC certificates are quantum-vulnerable).

Pure Python, no extra packages.
"""

from __future__ import annotations

import hashlib
import ipaddress
import os
import re
import socket
import ssl
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Dict, List, Optional, Tuple

GROUPS = {
    0x11EC: "X25519MLKEM768",
    0x6399: "X25519Kyber768Draft00",
    0x001D: "X25519",
    0x0017: "secp256r1",
    0x0018: "secp384r1",
    0x0019: "secp521r1",
    0x001E: "X448",
    0x0100: "ffdhe2048",
}
PQ_GROUPS = {0x11EC, 0x6399}
_HRR_RANDOM = bytes.fromhex("CF21AD74E59A6111BE1D8C021E65B891C2A211167ABB8C5E079E09E2C8A8339C")
_ML_KEM_Q = 3329

MAX_ENDPOINTS = 50
DEFAULT_TIMEOUT = 8.0
SERVICE_KEX = "key establishment (TLS, external endpoint)"
SERVICE_CERT = "authentication (X.509 certificate, TLS endpoint)"
COLLECTOR = "external-tls"
TARGET = "X25519MLKEM768 (hybrid ML-KEM-768 key exchange)"

_HOST = re.compile(r"^(?=.{1,253}$)(?!-)[A-Za-z0-9-]{1,63}(?<!-)(\.(?!-)[A-Za-z0-9-]{1,63}(?<!-))*\.?$")


def parse_endpoint(text: str) -> Tuple[str, int]:
    """'example.com', 'example.com:8443', 'https://example.com/x', '[::1]:443'
    -> (host, port). Raises ValueError for anything else."""
    value = (text or "").strip()
    value = re.sub(r"^[a-z][a-z0-9+.-]*://", "", value, flags=re.I)
    value = value.split("/", 1)[0].split("?", 1)[0].split("#", 1)[0]
    if "@" in value:
        raise ValueError("Enter a host name without a user name")
    port = 443
    if value.startswith("["):
        host, _, rest = value[1:].partition("]")
        if rest.startswith(":"):
            port = _port(rest[1:])
        elif rest:
            raise ValueError(f"'{text}' is not a host name")
    elif value.count(":") == 1:
        host, port_text = value.split(":")
        port = _port(port_text)
    else:
        host = value
    host = host.strip().rstrip(".").lower()
    if not host:
        raise ValueError("Enter a host name, for example www.example.com")
    try:
        ipaddress.ip_address(host)
    except ValueError:
        if not _HOST.match(host):
            raise ValueError(f"'{text}' is not a host name") from None
    return host, port


def _port(text: str) -> int:
    if not text.isdigit() or not 0 < int(text) < 65536:
        raise ValueError(f"'{text}' is not a port number")
    return int(text)


def endpoint_label(host: str, port: int) -> str:
    shown = f"[{host}]" if ":" in host else host
    return shown if port == 443 else f"{shown}:{port}"


# --------------------------------------------------------------- ClientHello

def _ml_kem_768_public_key() -> bytes:
    """A well-formed ML-KEM-768 encapsulation key (every coefficient < q, so it
    passes the FIPS 203 input check). Its private half is never needed: the
    probe stops at the ServerHello."""
    coeffs = [int.from_bytes(os.urandom(2), "little") % _ML_KEM_Q for _ in range(3 * 256)]
    out = bytearray()
    for i in range(0, len(coeffs), 2):
        a, b = coeffs[i], coeffs[i + 1]
        out += bytes((a & 0xFF, (a >> 8) | ((b & 0x0F) << 4), b >> 4))
    return bytes(out) + os.urandom(32)          # 1152-byte t + 32-byte rho


def _ext(kind: int, body: bytes) -> bytes:
    return struct.pack("!HH", kind, len(body)) + body


def _vec16(body: bytes) -> bytes:
    return struct.pack("!H", len(body)) + body


def client_hello(host: str) -> bytes:
    suites = [0x1301, 0x1302, 0x1303, 0xC02B, 0xC02F, 0xC02C, 0xC030, 0xCCA9, 0xCCA8, 0x009C, 0x009D]
    groups = [0x11EC, 0x001D, 0x0017, 0x0018]
    sigalgs = [0x0403, 0x0804, 0x0401, 0x0503, 0x0805, 0x0501, 0x0806, 0x0601, 0x0807, 0x0201]
    shares = (struct.pack("!HH", 0x11EC, 1216) + _ml_kem_768_public_key() + os.urandom(32)
              + struct.pack("!HH", 0x001D, 32) + os.urandom(32))
    exts = b""
    try:
        ipaddress.ip_address(host)
    except ValueError:
        name = host.encode("idna")
        exts += _ext(0x0000, _vec16(b"\x00" + _vec16(name)))
    exts += _ext(0x000A, _vec16(b"".join(struct.pack("!H", g) for g in groups)))
    exts += _ext(0x000B, b"\x01\x00")
    exts += _ext(0x000D, _vec16(b"".join(struct.pack("!H", s) for s in sigalgs)))
    exts += _ext(0x0010, _vec16(b"\x08http/1.1"))
    exts += _ext(0x0017, b"")                       # extended master secret
    exts += _ext(0xFF01, b"\x00")                   # renegotiation info
    exts += _ext(0x002B, b"\x04\x03\x04\x03\x03")   # TLS 1.3, 1.2
    exts += _ext(0x002D, b"\x01\x01")
    exts += _ext(0x0033, _vec16(shares))
    body = (b"\x03\x03" + os.urandom(32) + b"\x20" + os.urandom(32)
            + _vec16(b"".join(struct.pack("!H", s) for s in suites)) + b"\x01\x00" + _vec16(exts))
    handshake = b"\x01" + len(body).to_bytes(3, "big") + body
    return b"\x16\x03\x01" + struct.pack("!H", len(handshake)) + handshake


# ----------------------------------------------------------- ServerHello read

def _recv_exact(sock: socket.socket, n: int) -> bytes:
    data = b""
    while len(data) < n:
        chunk = sock.recv(n - len(data))
        if not chunk:
            raise ConnectionError("the server closed the connection")
        data += chunk
    return data


_ALERTS = {40: "handshake failure", 70: "protocol version", 71: "insufficient security",
           47: "illegal parameter", 50: "decode error", 112: "unrecognized name", 80: "internal error"}


def read_server_hello(sock: socket.socket) -> Dict[str, Any]:
    buffer = b""
    while True:
        head = _recv_exact(sock, 5)
        kind, length = head[0], struct.unpack("!H", head[3:5])[0]
        payload = _recv_exact(sock, length)
        if kind == 0x15:
            code = payload[1] if len(payload) > 1 else 0
            raise ConnectionError(f"the server refused the handshake ({_ALERTS.get(code, f'alert {code}')})")
        if kind != 0x16:
            raise ConnectionError("the server did not answer with TLS")
        buffer += payload
        if len(buffer) >= 4:
            need = int.from_bytes(buffer[1:4], "big") + 4
            if len(buffer) >= need:
                break
    if buffer[0] != 0x02:
        raise ConnectionError("unexpected TLS message from the server")
    return parse_server_hello(buffer[4:4 + int.from_bytes(buffer[1:4], "big")])


def parse_server_hello(body: bytes) -> Dict[str, Any]:
    legacy_version = struct.unpack("!H", body[0:2])[0]
    random = body[2:34]
    pos = 34
    sid_len = body[pos]
    pos += 1 + sid_len
    suite = struct.unpack("!H", body[pos:pos + 2])[0]
    pos += 3                                         # suite + compression
    version, group = legacy_version, None
    if pos + 2 <= len(body):
        ext_end = pos + 2 + struct.unpack("!H", body[pos:pos + 2])[0]
        pos += 2
        while pos + 4 <= ext_end:
            kind, length = struct.unpack("!HH", body[pos:pos + 4])
            data = body[pos + 4:pos + 4 + length]
            if kind == 0x002B and length == 2:
                version = struct.unpack("!H", data)[0]
            elif kind == 0x0033 and length >= 2:
                group = struct.unpack("!H", data[:2])[0]
            pos += 4 + length
    return {"version": version, "cipher_suite": suite, "group": group,
            "hello_retry": random == _HRR_RANDOM}


# ---------------------------------------------------------------- certificate

_SPKI_OIDS = [
    (bytes.fromhex("06096086480165030403" + "11"), "ML-DSA-44"),
    (bytes.fromhex("06096086480165030403" + "12"), "ML-DSA-65"),
    (bytes.fromhex("06096086480165030403" + "13"), "ML-DSA-87"),
    (bytes.fromhex("06092A864886F70D010101"), "RSA"),
    (bytes.fromhex("06032B6570"), "Ed25519"),
    (bytes.fromhex("06072A8648CE3D0201"), "EC"),
]
_CURVES = [(bytes.fromhex("06082A8648CE3D030107"), "P-256"), (bytes.fromhex("06052B81040022"), "P-384"),
           (bytes.fromhex("06052B81040023"), "P-521")]


def certificate_key(der: bytes) -> str:
    for oid, name in _SPKI_OIDS:
        if oid in der:
            if name == "EC":
                for curve_oid, curve in _CURVES:
                    if curve_oid in der:
                        return f"ECDSA/ECDH {curve}" if curve != "P-521" else "EC (ECDSA/ECDH)"
                return "EC (ECDSA/ECDH)"
            return name
    return "X.509 certificate (unrecognized key type)"


def fetch_certificate(host: str, port: int, timeout: float) -> Optional[bytes]:
    context = ssl.create_default_context()
    context.check_hostname = False
    context.verify_mode = ssl.CERT_NONE             # read the certificate, trust nothing
    try:
        ipaddress.ip_address(host)
        sni = None
    except ValueError:
        sni = host
    with socket.create_connection((host, port), timeout=timeout) as raw:
        with context.wrap_socket(raw, server_hostname=sni) as tls:
            return tls.getpeercert(binary_form=True)


# ----------------------------------------------------------------- the check

def probe(endpoint: str, timeout: float = DEFAULT_TIMEOUT) -> Dict[str, Any]:
    """Check one endpoint. Never raises: errors land in result['error']."""
    result: Dict[str, Any] = {"endpoint": endpoint, "checked_unix": int(time.time()), "ok": False}
    try:
        host, port = parse_endpoint(endpoint)
    except ValueError as exc:
        result["error"] = str(exc)
        return result
    result.update(host=host, port=port, endpoint=endpoint_label(host, port))
    started = time.monotonic()
    try:
        with socket.create_connection((host, port), timeout=timeout) as sock:
            sock.settimeout(timeout)
            sock.sendall(client_hello(host))
            hello = read_server_hello(sock)
    except socket.gaierror:
        result["error"] = "host name not found"
        return result
    except (socket.timeout, TimeoutError):
        result["error"] = "no answer (timed out)"
        return result
    except (OSError, ConnectionError, ValueError, IndexError, struct.error) as exc:
        result["error"] = str(exc) or exc.__class__.__name__
        return result
    result["elapsed_ms"] = int((time.monotonic() - started) * 1000)
    version = hello["version"]
    result["tls_version"] = {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1", 0x0301: "TLS 1.0"}.get(
        version, hex(version))
    group = hello["group"] if version == 0x0304 else None
    result["group"] = GROUPS.get(group, f"0x{group:04x}") if group is not None else None
    result["post_quantum"] = group in PQ_GROUPS
    result["ok"] = True
    try:
        der = fetch_certificate(host, port, timeout)
    except (OSError, ssl.SSLError, ValueError):
        der = None
    if der:
        result["certificate_sha256"] = "sha256:" + hashlib.sha256(der).hexdigest()
        result["certificate_key"] = certificate_key(der)
    return result


def probe_all(endpoints: List[str], timeout: float = DEFAULT_TIMEOUT, workers: int = 8) -> List[Dict[str, Any]]:
    endpoints = list(dict.fromkeys(endpoints))[:MAX_ENDPOINTS]
    if not endpoints:
        return []
    with ThreadPoolExecutor(max_workers=min(workers, len(endpoints))) as pool:
        return list(pool.map(lambda e: probe(e, timeout), endpoints))


def _kex_label(result: Dict[str, Any]) -> str:
    group = result.get("group")
    if group == "X25519MLKEM768":
        return "X25519MLKEM768 hybrid"
    if group in ("X25519", "X448"):
        return group
    if group and group.startswith("secp"):
        return "ECDH"
    if group and group.startswith("ffdhe"):
        return "DH"
    return "ECDH" if result.get("tls_version") == "TLS 1.2" else (group or "unknown key exchange")


def to_findings(results: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """qSearch-format findings for the reachable endpoints."""
    out: List[Dict[str, Any]] = []
    for r in results:
        if not r.get("ok"):
            continue
        asset = f"tls://{r['endpoint']}"
        evidence = f"{r['host']} port {r['port']} (TLS handshake)"
        base = {"asset": asset, "provenance": "directly observed", "confidence": "high",
                "last_observed_unix": r["checked_unix"], "collector": COLLECTOR}
        if r.get("post_quantum"):
            out.append(dict(base, algorithm=_kex_label(r), cryptographic_service=SERVICE_KEX,
                            classification="pqc-ready", risk="info", priority="none", target="",
                            source_of_evidence=evidence,
                            detail=f"{r['tls_version']}: the server chose {r['group']} (post-quantum hybrid)"))
        else:
            chose = f"the server chose {r['group']}" if r.get("group") else "classical key exchange only"
            out.append(dict(base, algorithm=_kex_label(r), cryptographic_service=SERVICE_KEX,
                            classification="quantum-vulnerable", risk="high", priority="P1", target=TARGET,
                            source_of_evidence=evidence,
                            detail=f"{r['tls_version']}: offered X25519MLKEM768, {chose}"))
        key = r.get("certificate_key")
        if key:
            pq = key.startswith("ML-DSA")
            out.append(dict(base, algorithm=key, cryptographic_service=SERVICE_CERT,
                            classification="pqc-ready" if pq else "quantum-vulnerable",
                            risk="info" if pq else "medium", priority="none" if pq else "P2",
                            target="" if pq else "ML-DSA-65",
                            source_of_evidence=r["certificate_sha256"],
                            detail=f"server certificate of {r['endpoint']} ({key} key)"))
    return out
