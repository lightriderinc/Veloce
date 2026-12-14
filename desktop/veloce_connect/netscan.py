"""Active network discovery: TLS and SSH servers in an address range.

For every address and port in the chosen ranges, connect; an SSH server
announces itself with its version banner and key-exchange lists (KEXINIT),
anything else is offered a TLS 1.3 ClientHello (the same one the External
endpoints check sends, with X25519MLKEM768 and the CNSA 2.0 groups). From the
answers come the key exchange the server agrees to and its certificate or
host-key algorithms. No login is attempted and no application data is sent.

Limits keep a scan polite: at most MAX_HOSTS addresses and MAX_PORTS ports,
short timeouts, and a bounded number of connections at a time.
"""

from __future__ import annotations

import hashlib
import ipaddress
import re
import socket
import ssl
import struct
import time
from concurrent.futures import ThreadPoolExecutor
from typing import Any, Callable, Dict, List, Optional, Tuple

from . import tlsprobe
from .netcapture import SSH_KEX_PQ, parse_ssh, ssh_agree, ssh_host_key_label, ssh_kex_label, tls_group_label

MAX_HOSTS = 4096
MAX_PORTS = 32
DEFAULT_PORTS = [443, 8443, 22, 636, 993, 995, 465, 5986, 3389]
CONNECT_TIMEOUT = 1.0
READ_TIMEOUT = 4.0
WORKERS = 128
COLLECTOR = "network-scan"
# What a current OpenSSH client (10.x) offers, in its order of preference:
# the key exchange it would agree with each server.
OPENSSH_CLIENT_KEX = ["mlkem768x25519-sha256", "sntrup761x25519-sha512", "sntrup761x25519-sha512@openssh.com",
                      "curve25519-sha256", "curve25519-sha256@libssh.org", "ecdh-sha2-nistp256",
                      "ecdh-sha2-nistp384", "ecdh-sha2-nistp521", "diffie-hellman-group-exchange-sha256",
                      "diffie-hellman-group16-sha512", "diffie-hellman-group18-sha512",
                      "diffie-hellman-group14-sha256"]
_BANNER = b"SSH-2.0-VeloceQSearch_1.6\r\n"


def parse_targets(text: str) -> List[str]:
    """'10.0.0.0/24, 10.0.1.5-20 server.local' -> addresses and host names.
    Raises ValueError for anything that is not an address, range or name."""
    out: List[str] = []
    for part in re.split(r"[\s,;]+", text or ""):
        if not part:
            continue
        try:
            if "/" in part:
                net = ipaddress.ip_network(part, strict=False)
                if net.num_addresses > MAX_HOSTS + 2:
                    raise ValueError(f"{part} has {net.num_addresses} addresses; scan at most {MAX_HOSTS} at a time")
                hosts = list(net.hosts()) if net.num_addresses > 2 else list(net)
                out += [str(h) for h in hosts]
                continue
            if "-" in part:
                first, last = part.split("-", 1)
                start = ipaddress.ip_address(first)
                end = ipaddress.ip_address(last) if ("." in last or ":" in last) else \
                    ipaddress.ip_address(".".join(first.split(".")[:3] + [last]))
                if end < start or int(end) - int(start) >= MAX_HOSTS:
                    raise ValueError(f"{part} is not a usable range (at most {MAX_HOSTS} addresses)")
                out += [str(ipaddress.ip_address(i)) for i in range(int(start), int(end) + 1)]
                continue
            out.append(str(ipaddress.ip_address(part)))
        except ValueError as exc:
            if "/" in part or re.match(r"^[0-9.:-]+$", part):
                raise ValueError(str(exc) if "addresses" in str(exc) or "range" in str(exc)
                                 else f"'{part}' is not an address, range or network") from None
            host, port = tlsprobe.parse_endpoint(part)   # validates a host name
            out.append(host)
    out = list(dict.fromkeys(out))
    if len(out) > MAX_HOSTS:
        raise ValueError(f"{len(out)} addresses; scan at most {MAX_HOSTS} at a time")
    return out


def parse_ports(text: str) -> List[int]:
    ports: List[int] = []
    for part in re.split(r"[\s,;]+", str(text or "")):
        if not part:
            continue
        if "-" in part:
            a, b = part.split("-", 1)
            lo, hi = int(a), int(b)
            if not (1 <= lo <= hi <= 65535) or hi - lo > MAX_PORTS:
                raise ValueError(f"'{part}' is not a usable port range")
            ports += list(range(lo, hi + 1))
        else:
            if not part.isdigit() or not 1 <= int(part) <= 65535:
                raise ValueError(f"'{part}' is not a port number")
            ports.append(int(part))
    ports = list(dict.fromkeys(ports))
    if not ports:
        raise ValueError("Enter at least one port, for example 443, 22")
    if len(ports) > MAX_PORTS:
        raise ValueError(f"At most {MAX_PORTS} ports at a time")
    return ports


def _label(host: str, port: int) -> str:
    return f"[{host}]:{port}" if ":" in host else f"{host}:{port}"


def _open(host: str, port: int) -> Optional[socket.socket]:
    try:
        return socket.create_connection((host, port), timeout=CONNECT_TIMEOUT)
    except OSError:
        return None


def _probe_ssh(sock: socket.socket, first: bytes) -> Dict[str, Any]:
    sock.settimeout(READ_TIMEOUT)
    data = first
    try:
        sock.sendall(_BANNER)
        deadline = time.monotonic() + READ_TIMEOUT
        while time.monotonic() < deadline and len(data) < 65536:
            parsed = parse_ssh(data)
            if parsed and "kex" in parsed:
                break
            chunk = sock.recv(16384)
            if not chunk:
                break
            data += chunk
    except OSError:
        pass
    parsed = parse_ssh(data) or {}
    result: Dict[str, Any] = {"protocol": "ssh", "ok": bool(parsed.get("banner")), "banner": parsed.get("banner")}
    if parsed.get("kex"):
        result.update(kex=parsed["kex"], host_keys=parsed.get("host_keys", []),
                      agreed_kex=ssh_agree(OPENSSH_CLIENT_KEX, parsed["kex"]),
                      post_quantum=any(n in SSH_KEX_PQ for n in parsed["kex"]))
    return result


def _probe_tls(host: str, port: int, sock: socket.socket) -> Dict[str, Any]:
    result: Dict[str, Any] = {"protocol": "tls", "ok": False}
    try:
        sock.settimeout(READ_TIMEOUT)
        sock.sendall(tlsprobe.client_hello(host))     # no server name for an address
        hello = tlsprobe.read_server_hello(sock)
    except (OSError, ValueError, IndexError, struct.error) as exc:
        result["error"] = str(exc) or exc.__class__.__name__
        return result
    version = hello["version"]
    result["tls_version"] = {0x0304: "TLS 1.3", 0x0303: "TLS 1.2", 0x0302: "TLS 1.1",
                             0x0301: "TLS 1.0"}.get(version, hex(version))
    group = hello["group"] if version == 0x0304 else None
    result["group"] = tlsprobe.GROUPS.get(group, f"0x{group:04x}") if group is not None else None
    result["post_quantum"] = group in tlsprobe.PQ_GROUPS
    result["ok"] = True
    try:
        der = tlsprobe.fetch_certificate(host, port, READ_TIMEOUT)
    except (OSError, ssl.SSLError, ValueError):
        der = None
    if der:
        from .netcapture import certificate_info
        info = certificate_info(der)
        result.update(certificate_sha256="sha256:" + hashlib.sha256(der).hexdigest(),
                      certificate_key=info["key"], certificate_subject=info.get("subject"))
    return result


def probe(host: str, port: int) -> Optional[Dict[str, Any]]:
    """One address and port: None when closed, else what answered."""
    sock = _open(host, port)
    if sock is None:
        return None
    started = time.monotonic()
    with sock:
        try:
            sock.settimeout(1.2)                       # SSH servers speak first; TLS servers wait
            first = sock.recv(4096)
        except (socket.timeout, TimeoutError):
            first = b""
        except OSError:
            return {"host": host, "port": port, "endpoint": _label(host, port), "protocol": "unknown",
                    "ok": False, "error": "closed the connection", "checked_unix": int(time.time())}
        if first.startswith(b"SSH-") or b"\nSSH-" in first:
            result = _probe_ssh(sock, first)
        elif first:
            result = {"protocol": "other", "ok": False,
                      "error": "not TLS or SSH (the service sent a plain-text greeting)"}
        else:
            result = _probe_tls(host, port, sock)
    result.update(host=host, port=port, endpoint=_label(host, port), checked_unix=int(time.time()),
                  elapsed_ms=int((time.monotonic() - started) * 1000))
    return result


def scan(targets: List[str], ports: List[int], progress: Optional[Callable[[int, int], None]] = None,
         should_stop: Optional[Callable[[], bool]] = None) -> Dict[str, Any]:
    """Every open TLS or SSH service in the targets."""
    work = [(h, p) for h in targets for p in ports]
    started = time.time()
    found: List[Dict[str, Any]] = []
    done = 0

    def one(item: Tuple[str, int]) -> Optional[Dict[str, Any]]:
        if should_stop and should_stop():
            return None
        return probe(*item)

    with ThreadPoolExecutor(max_workers=min(WORKERS, max(1, len(work)))) as pool:
        for result in pool.map(one, work):
            done += 1
            if result is not None and result.get("protocol") in ("tls", "ssh", "other", "unknown"):
                found.append(result)
            if progress and (done % 64 == 0 or done == len(work)):
                progress(done, len(work))
    found.sort(key=lambda r: (_sort_key(r["host"]), r["port"]))
    return {"started_unix": int(started), "finished_unix": int(time.time()), "addresses": len(targets),
            "ports": ports, "probes": len(work), "stopped": bool(should_stop and should_stop()),
            "services": found}


def _sort_key(host: str) -> Tuple[int, Any]:
    try:
        return (0, int(ipaddress.ip_address(host)))
    except ValueError:
        return (1, host)


def to_findings(result: Dict[str, Any]) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for r in result.get("services", []):
        if not r.get("ok"):
            continue
        base = {"provenance": "directly observed", "confidence": "high", "collector": COLLECTOR,
                "last_observed_unix": r["checked_unix"]}
        if r["protocol"] == "tls":
            asset = f"tls://{r['endpoint']}"
            evidence = f"{r['endpoint']} (TLS handshake, network range scan)"
            group = r.get("group")
            label = tls_group_label(group) if group else "ECDH"
            if r.get("post_quantum"):
                out.append(dict(base, asset=asset, algorithm=label,
                                cryptographic_service="key establishment (TLS, network range scan)",
                                classification="pqc-ready", risk="info", priority="none", target="",
                                source_of_evidence=evidence,
                                detail=f"{r['tls_version']}: offered X25519MLKEM768; the server chose {group} (post-quantum)"))
            else:
                chose = f"the server chose {group}" if group else "classical key exchange only"
                out.append(dict(base, asset=asset, algorithm=label,
                                cryptographic_service="key establishment (TLS, network range scan)",
                                classification="quantum-vulnerable", risk="high", priority="P1",
                                target=tlsprobe.TARGET, source_of_evidence=evidence,
                                detail=f"{r['tls_version']}: offered X25519MLKEM768; {chose}"))
            key = r.get("certificate_key")
            if key:
                pq = str(key).startswith("ML-DSA")
                subject = f" {r['certificate_subject']}" if r.get("certificate_subject") else ""
                out.append(dict(base, asset=asset, algorithm=key,
                                cryptographic_service="authentication (X.509 certificate, network range scan)",
                                classification="pqc-ready" if pq else "quantum-vulnerable",
                                risk="info" if pq else "medium", priority="none" if pq else "P2",
                                target="" if pq else "ML-DSA-65", source_of_evidence=r.get("certificate_sha256", evidence),
                                detail=f"server certificate{subject} ({key} key)"))
        elif r["protocol"] == "ssh" and r.get("kex"):
            asset = f"ssh://{r['endpoint']}"
            evidence = f"{r['endpoint']} (SSH key exchange lists, network range scan)"
            banner = f" ({r['banner']})" if r.get("banner") else ""
            pq = [n for n in r["kex"] if n in SSH_KEX_PQ]
            agreed = r.get("agreed_kex") or r["kex"][0]
            if pq:
                out.append(dict(base, asset=asset, algorithm=ssh_kex_label(pq[0]),
                                cryptographic_service="key establishment (SSH, network range scan)",
                                classification="pqc-ready", risk="info", priority="none", target="",
                                source_of_evidence=evidence,
                                detail=f"SSH server{banner} offers {pq[0]} (post-quantum hybrid); "
                                       f"a current OpenSSH client agrees {agreed}"))
            else:
                out.append(dict(base, asset=asset, algorithm=ssh_kex_label(agreed),
                                cryptographic_service="key establishment (SSH, network range scan)",
                                classification="quantum-vulnerable", risk="high", priority="P1",
                                target="mlkem768x25519-sha256 (OpenSSH 9.9 or later)", source_of_evidence=evidence,
                                detail=f"SSH server{banner} offers no post-quantum key exchange; "
                                       f"a current OpenSSH client agrees {agreed}"))
            seen = set()
            for hk in r.get("host_keys", []):
                label = ssh_host_key_label(hk)
                if label in seen:
                    continue
                seen.add(label)
                out.append(dict(base, asset=asset, algorithm=label,
                                cryptographic_service="authentication (SSH host key, network range scan)",
                                classification="quantum-vulnerable", risk="medium", priority="P2",
                                target="post-quantum SSH host keys (ML-DSA; IETF draft, not yet in OpenSSH)",
                                source_of_evidence=evidence, detail=f"SSH server{banner} has a {hk} host key"))
    return out
