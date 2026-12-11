"""Post-quantum TLS check: authentication, certificate chain and policy.

The quick check in tlsprobe.py stops at the ServerHello, so it can say which
key exchange a server picks but not how the server proves who it is. This
module completes real TLS 1.3 handshakes with the OpenSSL 3.5+ command-line
program (Apache-2.0, ML-KEM and ML-DSA built in) and reports:

* authentication: the signature the server used in TLS 1.3
  (ML-DSA-44/65/87 is post-quantum; RSA, ECDSA and EdDSA are not)
* the certificate chain: every certificate's key and signature, whether the
  chain verifies against the trusted CAs (the system store, or a CA file
  for a private or outside CA), and whether it is hybrid (X9.146 alternative
  key and signature, or a composite ML-DSA signature)
* policy: whether the server completes a handshake that meets a profile,
  CNSA 2.0 by default (TLS 1.3, AES-256-GCM, ML-KEM-1024 or
  SecP384r1MLKEM1024, ML-DSA-87), and which parts it misses

OpenSSL is found from VELOCE_OPENSSL, the folder next to Veloce, or PATH;
without OpenSSL 3.5 or later the check reports that and the quick check still
runs. No data is sent after the handshake.
"""

from __future__ import annotations

import base64
import os
import re
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

MIN_OPENSSL = (3, 5, 0)
TIMEOUT = 15.0

# What the discovery handshake offers: post-quantum first, then classical, so
# the server's own choice shows what it prefers.
OFFER_GROUPS = "X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:MLKEM1024:MLKEM768:X25519:secp384r1:secp256r1"
OFFER_SIGALGS = ("mldsa87:mldsa65:mldsa44:ecdsa_secp384r1_sha384:ecdsa_secp256r1_sha256:ecdsa_secp521r1_sha512:"
                 "ed25519:ed448:rsa_pss_rsae_sha256:rsa_pss_rsae_sha384:rsa_pss_rsae_sha512:"
                 "rsa_pss_pss_sha256:rsa_pkcs1_sha256:rsa_pkcs1_sha384:rsa_pkcs1_sha512")

PROFILES: Dict[str, Dict[str, Any]] = {
    "cnsa2": {
        "name": "CNSA 2.0",
        "protocol": "TLSv1.3",
        "ciphersuites": ["TLS_AES_256_GCM_SHA384"],
        "groups": ["MLKEM1024", "SecP384r1MLKEM1024"],
        "sigalgs": ["mldsa87"],
    },
    "nist-pqc": {
        "name": "NIST post-quantum",
        "protocol": "TLSv1.3",
        "ciphersuites": ["TLS_AES_256_GCM_SHA384", "TLS_AES_128_GCM_SHA256", "TLS_CHACHA20_POLY1305_SHA256"],
        "groups": ["X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM768", "MLKEM1024"],
        "sigalgs": ["mldsa44", "mldsa65", "mldsa87"],
    },
}
DEFAULT_PROFILE = "cnsa2"

_PQ_SIGNATURES = {"mldsa44": "ML-DSA-44", "mldsa65": "ML-DSA-65", "mldsa87": "ML-DSA-87"}
_PQ_GROUPS = {"X25519MLKEM768", "SecP256r1MLKEM768", "SecP384r1MLKEM1024", "MLKEM512", "MLKEM768", "MLKEM1024",
              "X448MLKEM1024", "curveSM2MLKEM768"}
_SIGNATURE_NAMES = {
    "ecdsa_secp256r1_sha256": "ECDSA P-256", "ecdsa_secp384r1_sha384": "ECDSA P-384",
    "ecdsa_secp521r1_sha512": "ECDSA P-521", "ed25519": "Ed25519", "ed448": "Ed448",
    "rsa_pss_rsae_sha256": "RSA-PSS", "rsa_pss_rsae_sha384": "RSA-PSS", "rsa_pss_rsae_sha512": "RSA-PSS",
    "rsa_pss_pss_sha256": "RSA-PSS", "rsa_pkcs1_sha256": "RSA PKCS#1", "rsa_pkcs1_sha384": "RSA PKCS#1",
    "rsa_pkcs1_sha512": "RSA PKCS#1", "ecdsa_sha256": "ECDSA", "ecdsa_sha384": "ECDSA",
}
_GROUP_NAMES = {"MLKEM1024": "ML-KEM-1024", "MLKEM768": "ML-KEM-768", "MLKEM512": "ML-KEM-512"}

# Hybrid certificates. X9.146 puts a second key and signature in extensions
# (subjectAltPublicKeyInfo 2.5.29.72, altSignatureAlgorithm 2.5.29.73,
# altSignatureValue 2.5.29.74); composite ML-DSA (IETF LAMPS drafts) uses one
# combined signature OID.
_X9146_OIDS = (bytes.fromhex("0603551d48"), bytes.fromhex("0603551d49"), bytes.fromhex("0603551d4a"))
_COMPOSITE_OLD = bytes.fromhex("060b6086480186fa6b500801")      # 2.16.840.1.114027.80.8.1.x (early drafts)
_COMPOSITE_NEW = re.compile(re.escape(bytes.fromhex("06082b06010505070600")[:-1]) + b"[\x25-\x36]")
#                 1.3.6.1.5.5.7.6.37 to .54 (draft-ietf-lamps-pq-composite-sigs)


# ------------------------------------------------------------- find OpenSSL

def _version_of(path: str) -> Optional[Tuple[int, int, int]]:
    try:
        out = subprocess.run([path, "version"], capture_output=True, text=True, timeout=10,
                             **_no_window()).stdout
    except (OSError, subprocess.SubprocessError):
        return None
    m = re.search(r"OpenSSL (\d+)\.(\d+)\.(\d+)", out)
    return tuple(int(x) for x in m.groups()) if m else None  # type: ignore[return-value]


def _no_window() -> Dict[str, Any]:
    if os.name == "nt":
        return {"creationflags": 0x08000000}           # CREATE_NO_WINDOW
    return {}


def _candidates() -> List[str]:
    names = ["openssl.exe", "openssl"] if os.name == "nt" else ["openssl"]
    out: List[str] = []
    env = os.environ.get("VELOCE_OPENSSL")
    if env:
        out.append(env)
    bases = [Path(getattr(sys, "_MEIPASS", "")), Path(sys.executable).parent, Path(__file__).resolve().parents[1]]
    for base in bases:
        if str(base):
            for name in names:
                out += [str(base / "openssl" / name), str(base / "openssl" / "bin" / name)]
    for name in names:
        found = shutil.which(name)
        if found:
            out.append(found)
    if os.name == "nt":
        for root in (os.environ.get("ProgramFiles", r"C:\Program Files"), os.environ.get("ProgramW6432", "")):
            if root:
                out += [os.path.join(root, "OpenSSL-Win64", "bin", "openssl.exe"),
                        os.path.join(root, "FireDaemon OpenSSL 3", "bin", "openssl.exe"),
                        os.path.join(root, "Git", "usr", "bin", "openssl.exe"),
                        os.path.join(root, "Git", "mingw64", "bin", "openssl.exe")]
    return list(dict.fromkeys(out))


_FOUND: Optional[Dict[str, Any]] = None


def find_openssl(refresh: bool = False) -> Dict[str, Any]:
    """{"path", "version"} of the first OpenSSL 3.5+, or {"path": None, "reason"}."""
    global _FOUND
    if _FOUND is not None and not refresh:
        return _FOUND
    best: Optional[Tuple[str, Tuple[int, int, int]]] = None
    older: List[str] = []
    for path in _candidates():
        if not os.path.isfile(path):
            continue
        version = _version_of(path)
        if version is None:
            continue
        if version >= MIN_OPENSSL:
            best = (path, version)
            break
        older.append(f"{path} ({'.'.join(map(str, version))})")
    if best:
        _FOUND = {"path": best[0], "version": ".".join(map(str, best[1]))}
    else:
        reason = "OpenSSL 3.5 or later was not found"
        if older:
            reason += "; found only older versions: " + ", ".join(older)
        _FOUND = {"path": None, "reason": reason}
    return _FOUND


# ------------------------------------------------------- one TLS handshake

def _s_client(openssl: str, host: str, port: int, args: List[str], ca_file: Optional[str],
              timeout: float) -> Tuple[str, Optional[str]]:
    cmd = [openssl, "s_client", "-connect", f"{host}:{port}", "-showcerts"]
    if not re.match(r"^[0-9.]+$|:", host):
        cmd += ["-servername", host]
    if ca_file:
        cmd += ["-CAfile", ca_file]
    elif os.name == "nt":
        cmd += ["-CAstore", "org.openssl.winstore://"]
    cmd += args
    env = dict(os.environ)
    try:
        proc = subprocess.run(cmd, input="", capture_output=True, text=True, timeout=timeout, env=env,
                              **_no_window())
    except subprocess.TimeoutExpired:
        return "", "no answer (timed out)"
    except OSError as exc:
        return "", f"could not run OpenSSL: {exc}"
    return proc.stdout + "\n" + proc.stderr, None


def _field(pattern: str, text: str) -> Optional[str]:
    m = re.search(pattern, text, re.M)
    return m.group(1).strip() if m else None


def _pem_blocks(text: str) -> List[bytes]:
    out = []
    for body in re.findall(r"-----BEGIN CERTIFICATE-----(.*?)-----END CERTIFICATE-----", text, re.S):
        try:
            out.append(base64.b64decode("".join(body.split())))
        except ValueError:
            pass
    return out


def _hybrid_kind(der: bytes) -> Optional[str]:
    if all(oid in der for oid in _X9146_OIDS[:2]):
        return "X9.146 (classical + alternative post-quantum signature)"
    if _COMPOSITE_OLD in der or _COMPOSITE_NEW.search(der):
        return "composite ML-DSA"
    return None


_CURVE_LABELS = {"secp256r1": "ECDSA P-256", "prime256v1": "ECDSA P-256", "secp384r1": "ECDSA P-384",
                 "secp521r1": "ECDSA P-521"}
_SIGALG_LABELS = {"ecdsa-with-SHA256": "ECDSA with SHA-256", "ecdsa-with-SHA384": "ECDSA with SHA-384",
                  "ecdsa-with-SHA512": "ECDSA with SHA-512", "sha256WithRSAEncryption": "RSA with SHA-256",
                  "sha384WithRSAEncryption": "RSA with SHA-384", "sha512WithRSAEncryption": "RSA with SHA-512",
                  "rsassaPss": "RSA-PSS", "ED25519": "Ed25519", "ED448": "Ed448"}


def _key_label(text: str) -> str:
    """OpenSSL's "a:PKEY:" text: "ML-DSA-87, 20736 (bit)", "EC, (secp384r1)", "RSA, 2048 (bit)"."""
    text = text.strip()
    curve = re.search(r"\((\w+)\)", text)
    name = text.split(",")[0].strip()
    bits = re.search(r"(\d+) \(bit\)", text)
    upper = name.upper()
    if upper in ("EC", "ID-ECPUBLICKEY"):
        return _CURVE_LABELS.get(curve.group(1), f"ECDSA {curve.group(1)}") if curve else "ECDSA"
    if upper in ("RSA", "RSASSA-PSS"):
        return f"RSA-{bits.group(1)}" if bits else "RSA"
    return {"ED25519": "Ed25519", "ED448": "Ed448"}.get(upper, name)


def parse_s_client(text: str) -> Dict[str, Any]:
    """The facts of one s_client run (tested against OpenSSL 3.5 output)."""
    out: Dict[str, Any] = {}
    protocol = _field(r"^\s*Protocol\s*:\s*(\S+)", text)
    cipher = _field(r"^New, \S+, Cipher is (\S+)", text) or _field(r"^\s*Cipher\s*:\s*(\S+)", text)
    connected = bool(cipher and cipher not in ("(NONE)", "0000"))
    out["connected"] = connected
    if not connected:
        alert = _field(r"alert ([a-z ]+?)(?::|$)", text) or _field(r"error:[0-9A-F]+:[^:]*:[^:]*:([^:\n]+)", text)
        out["error"] = alert or "the handshake failed"
        return out
    out["protocol"] = protocol
    out["cipher"] = cipher
    sig = _field(r"^Peer signature type:\s*(\S+)", text)
    out["signature_raw"] = sig
    out["signature"] = _PQ_SIGNATURES.get(sig or "", _SIGNATURE_NAMES.get(sig or "", sig))
    out["auth_post_quantum"] = (sig or "") in _PQ_SIGNATURES
    group = _field(r"^Negotiated TLS1\.3 group:\s*(\S+)", text) or _field(r"^(?:Server|Peer) Temp Key:\s*([^,\n]+)", text)
    out["group_raw"] = group
    out["group"] = _GROUP_NAMES.get(group or "", group)
    out["kex_post_quantum"] = (group or "") in _PQ_GROUPS
    code = _field(r"^Verify return code:\s*(\d+)", text)
    out["verified"] = code == "0"
    out["verify_message"] = _field(r"^Verify return code:\s*\d+\s*\((.*)\)", text) or ""
    chain = []
    for m in re.finditer(r"^\s*(\d+) s:(.*)\n\s*i:(.*)\n(?:\s*a:PKEY: ([^;\n]*); sigalg: ([^\n]*)\n)?", text, re.M):
        chain.append({"depth": int(m.group(1)), "subject": m.group(2).strip(), "issuer": m.group(3).strip(),
                      "key": _key_label(m.group(4) or ""),
                      "signature": _SIGALG_LABELS.get((m.group(5) or "").strip(), (m.group(5) or "").strip())})
    for cert, der in zip(chain, _pem_blocks(text)):
        kind = _hybrid_kind(der)
        if kind:
            cert["hybrid"] = kind
    out["chain"] = chain
    out["hybrid"] = next((c["hybrid"] for c in chain if c.get("hybrid")), None)
    if out["hybrid"] and out["hybrid"].startswith("X9.146"):
        # OpenSSL verifies the classical signatures only; the alternative
        # ML-DSA key and signature are carried in extensions it does not read.
        out["hybrid_note"] = "the alternative post-quantum signature is present but OpenSSL checks only the classical one"
    return out


# ---------------------------------------------------------------- the check

def _policy_args(profile: Dict[str, Any]) -> List[str]:
    args = ["-tls1_3"] if profile["protocol"] == "TLSv1.3" else []
    return args + ["-ciphersuites", ":".join(profile["ciphersuites"]), "-groups", ":".join(profile["groups"]),
                   "-sigalgs", ":".join(profile["sigalgs"])]


def _misses(seen: Dict[str, Any], profile: Dict[str, Any]) -> List[str]:
    """Why the server's own choices miss the profile (from the open handshake)."""
    if not seen.get("connected"):
        return []
    misses = []
    if seen.get("protocol") != profile["protocol"]:
        misses.append(f"uses {seen.get('protocol')}, not {profile['protocol'].replace('TLSv', 'TLS ')}")
    if seen.get("cipher") not in profile["ciphersuites"]:
        misses.append(f"chose cipher {seen.get('cipher')}")
    if seen.get("group_raw") not in profile["groups"]:
        wanted = " or ".join(_GROUP_NAMES.get(g, g) for g in profile["groups"])
        misses.append(f"chose key exchange {seen.get('group') or 'classical'}, not {wanted}")
    if seen.get("signature_raw") not in profile["sigalgs"]:
        wanted = " or ".join(_PQ_SIGNATURES.get(s, s) for s in profile["sigalgs"])
        misses.append(f"signs with {seen.get('signature') or 'an unknown algorithm'}, not {wanted}")
    if not seen.get("verified"):
        misses.append(f"certificate chain not trusted ({seen.get('verify_message') or 'not verified'})")
    return misses


def check(host: str, port: int, ca_file: Optional[str] = None, profile_id: str = DEFAULT_PROFILE,
          timeout: float = TIMEOUT) -> Dict[str, Any]:
    """Two handshakes: an open one (what the server prefers) and one limited
    to the profile (whether the server can meet it). Never raises."""
    found = find_openssl()
    if not found.get("path"):
        return {"available": False, "reason": found.get("reason")}
    profile = PROFILES.get(profile_id) or PROFILES[DEFAULT_PROFILE]
    result: Dict[str, Any] = {"available": True, "openssl": found["version"], "profile": profile["name"]}
    if ca_file and not os.path.isfile(ca_file):
        result["ca_file_error"] = f"CA file not found: {ca_file}"
        ca_file = None
    result["trust"] = "CA file " + os.path.basename(ca_file) if ca_file else "system certificate store"

    text, error = _s_client(found["path"], host, port, ["-groups", OFFER_GROUPS, "-sigalgs", OFFER_SIGALGS],
                            ca_file, timeout)
    seen = {"connected": False, "error": error} if error else parse_s_client(text)
    result["handshake"] = seen

    text, error = _s_client(found["path"], host, port, _policy_args(profile), ca_file, timeout)
    strict = {"connected": False, "error": error} if error else parse_s_client(text)
    passed = bool(strict.get("connected") and strict.get("verified")
                  and strict.get("signature_raw") in profile["sigalgs"]
                  and strict.get("group_raw") in profile["groups"])
    reasons: List[str] = []
    if not passed:
        if strict.get("connected") and not strict.get("verified"):
            reasons.append(f"certificate chain not trusted ({strict.get('verify_message') or 'not verified'})")
        elif not strict.get("connected"):
            reasons.append("refused a handshake limited to the profile"
                           + (f" ({strict['error']})" if strict.get("error") else ""))
        reasons += [r for r in _misses(seen, profile) if r not in reasons]
    result["policy"] = {"pass": passed, "reasons": reasons, "handshake": {
        k: strict.get(k) for k in ("connected", "protocol", "cipher", "group", "signature", "verified", "error")
        if strict.get(k) is not None}}
    return result


def summary(result: Dict[str, Any]) -> str:
    """One line for the endpoint list."""
    if not result.get("available"):
        return result.get("reason") or "post-quantum TLS check not available"
    seen = result.get("handshake") or {}
    if not seen.get("connected"):
        return f"TLS 1.3 handshake failed: {seen.get('error')}"
    parts = [f"signs with {seen.get('signature') or '?'}",
             "chain trusted" if seen.get("verified") else f"chain not trusted ({seen.get('verify_message')})"]
    if seen.get("hybrid"):
        parts.append(f"hybrid certificate: {seen['hybrid']}")
    policy = result.get("policy") or {}
    parts.append(f"{result.get('profile')}: {'pass' if policy.get('pass') else 'fail'}")
    return " · ".join(parts)
