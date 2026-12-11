"""Signed CBOMs: CycloneDX 1.6 JSON signatures (JSF, multi-signature).

Every CBOM Veloce Desktop writes is signed twice by keys of this computer:

  ML-DSA-65  (FIPS 204, post-quantum)   algorithm "urn:oid:2.16.840.1.101.3.4.3.18"
  ECDSA P-256 with SHA-256              algorithm "ES256" (JWA), so that
                                        today's JSF and CycloneDX tools verify it

Format (JSF 0.82, the signature schema CycloneDX 1.6 uses):

  "signature": {"signers": [
      {"algorithm": "urn:oid:2.16.840.1.101.3.4.3.18", "keyId": "<id>", "value": "<base64url>"},
      {"algorithm": "ES256", "keyId": "<id>", "publicKey": {"kty": "EC", ...}, "value": "<base64url>"}]}

Each signer signs the RFC 8785 (JCS) canonical form of the whole BOM in which
"signature" holds only that signer, without its "value" (JSF multiple
signatures). JSF public keys are EC, OKP or RSA only, so the ML-DSA public key
travels in metadata.properties ("veloce:signing:ml-dsa-65:public-key",
base64), inside the signed content. A key ID is the first 32 hex digits of
SHA-256 over the raw public key (ML-DSA: the FIPS 204 encoding; EC: the
uncompressed point 04||X||Y).

The signature proves that the CBOM was not changed after it was signed and
which key signed it. That the key belongs to a given computer is established
by comparing its key ID with the one that computer's Veloce shows.

Keys (Windows): persisted in the Microsoft Software Key Storage Provider for
the signed-in user, created on first use, never exported (CNG/NCrypt).
Verification: Windows CNG (BCrypt), else the Python "cryptography" package
when installed, else "not checked".

Run as a script to verify a file:  python signing.py cbom.cdx.json
This file has no Veloce imports so it can be handed to an auditor as is.
"""

from __future__ import annotations

import base64
import copy
import hashlib
import json
import math
import os
import struct
import sys
from dataclasses import dataclass, field
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple

ML_DSA_65 = "urn:oid:2.16.840.1.101.3.4.3.18"   # id-ml-dsa-65; JSF: other algorithms as URIs
ES256 = "ES256"
PROPERTY_PREFIX = "veloce:signing:"
MLDSA_PUBLIC_PROPERTY = PROPERTY_PREFIX + "ml-dsa-65:public-key"
ALGORITHM_NAMES = {ML_DSA_65: "ML-DSA-65", ES256: "ECDSA P-256"}
MLDSA65_PUBLIC_BYTES = 1952
MLDSA65_SIGNATURE_BYTES = 3309


# ------------------------------------------------------------- RFC 8785

def _number(value: float) -> str:
    """ECMAScript Number-to-String, as RFC 8785 requires."""
    if isinstance(value, int):
        if abs(value) <= 2 ** 53:
            return str(value)
        value = float(value)
    if math.isnan(value) or math.isinf(value):
        raise ValueError("JSON has no NaN or Infinity")
    if value == 0:
        return "0"
    if value.is_integer() and abs(value) < 1e21:
        return str(int(value))
    sign = "-" if value < 0 else ""
    mantissa, _, exp_text = repr(abs(value)).partition("e")
    exponent = int(exp_text) if exp_text else 0
    whole, _, fraction = mantissa.partition(".")
    if whole.strip("0"):
        point = len(whole.lstrip("0")) + exponent
    else:
        point = exponent - (len(fraction) - len(fraction.lstrip("0")))
    digits = (whole + fraction).lstrip("0").rstrip("0")
    count = len(digits)
    if count <= point <= 21:
        text = digits + "0" * (point - count)
    elif 0 < point <= 21:
        text = digits[:point] + "." + digits[point:]
    elif -6 < point <= 0:
        text = "0." + "0" * (-point) + digits
    else:
        e = point - 1
        text = digits[0] + ("." + digits[1:] if count > 1 else "") + ("e+" if e > 0 else "e-") + str(abs(e))
    return sign + text


def _jcs(value: Any) -> str:
    if value is None:
        return "null"
    if value is True:
        return "true"
    if value is False:
        return "false"
    if isinstance(value, (int, float)):
        return _number(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(_jcs(v) for v in value) + "]"
    if isinstance(value, dict):
        keys = sorted(value, key=lambda k: k.encode("utf-16-be"))   # UTF-16 code units
        return "{" + ",".join(json.dumps(k, ensure_ascii=False) + ":" + _jcs(value[k]) for k in keys) + "}"
    raise TypeError(f"not JSON: {type(value).__name__}")


def canonical(value: Any) -> bytes:
    """RFC 8785 JSON Canonicalization Scheme, UTF-8."""
    return _jcs(value).encode("utf-8")


def b64u(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64u_decode(text: str) -> bytes:
    return base64.urlsafe_b64decode(text + "=" * (-len(text) % 4))


def key_id(public: bytes) -> str:
    return hashlib.sha256(public).hexdigest()[:32]


# --------------------------------------------------------------- signing

@dataclass
class SigningKey:
    """One signing key: its JSF algorithm, raw public key, and a signer
    callable that never exposes the private key."""
    algorithm: str                      # ML_DSA_65 or ES256
    public: bytes                       # ML-DSA: 1952 bytes; EC: 04||X||Y
    sign: Callable[[bytes], bytes]      # message -> signature (ES256: r||s)
    store: str = ""                     # where the private key lives

    @property
    def name(self) -> str:
        return ALGORITHM_NAMES.get(self.algorithm, self.algorithm)

    @property
    def key_id(self) -> str:
        return key_id(self.public)


def _ec_jwk(public: bytes) -> Dict[str, str]:
    if len(public) != 65 or public[0] != 4:
        raise ValueError("ECDSA P-256 public key must be the uncompressed point")
    return {"kty": "EC", "crv": "P-256", "x": b64u(public[1:33]), "y": b64u(public[33:])}


def _signer_object(key: SigningKey) -> Dict[str, Any]:
    signer: Dict[str, Any] = {"algorithm": key.algorithm, "keyId": key.key_id}
    if key.algorithm == ES256:
        signer["publicKey"] = _ec_jwk(key.public)
    return signer


def _without_signing_properties(doc: Dict[str, Any]) -> None:
    metadata = doc.get("metadata")
    if isinstance(metadata, dict) and isinstance(metadata.get("properties"), list):
        metadata["properties"] = [p for p in metadata["properties"]
                                  if not str((p or {}).get("name", "")).startswith(PROPERTY_PREFIX)]
        if not metadata["properties"]:
            del metadata["properties"]


def sign_cbom(cbom: Dict[str, Any], keys: Sequence[SigningKey]) -> Dict[str, Any]:
    """A signed copy of the BOM (an earlier signature is replaced)."""
    if not keys:
        raise ValueError("no signing key")
    doc = copy.deepcopy(cbom)
    doc.pop("signature", None)
    _without_signing_properties(doc)
    metadata = doc.setdefault("metadata", {})
    properties = metadata.setdefault("properties", [])
    for key in keys:
        if key.algorithm == ML_DSA_65:
            properties.append({"name": MLDSA_PUBLIC_PROPERTY,
                               "value": base64.b64encode(key.public).decode("ascii")})
    if not properties:
        del metadata["properties"]
    signers = []
    for key in keys:
        signer = _signer_object(key)
        doc["signature"] = {"signers": [signer]}
        signer = dict(signer, value=b64u(key.sign(canonical(doc))))
        signers.append(signer)
    doc["signature"] = {"signers": signers}
    return doc


# ---------------------------------------------------------- verification

Verifier = Callable[[str, bytes, bytes, bytes], Optional[bool]]   # alg, public, message, sig


def _verify_with_cryptography(algorithm: str, public: bytes, message: bytes, signature: bytes) -> Optional[bool]:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
        from cryptography.hazmat.primitives.asymmetric import ec
        from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature
    except ImportError:
        return None
    try:
        if algorithm == ES256:
            if len(signature) != 64:
                return False
            der = encode_dss_signature(int.from_bytes(signature[:32], "big"), int.from_bytes(signature[32:], "big"))
            ec.EllipticCurvePublicKey.from_encoded_point(ec.SECP256R1(), public).verify(
                der, message, ec.ECDSA(hashes.SHA256()))
            return True
        if algorithm == ML_DSA_65:
            try:
                from cryptography.hazmat.primitives.asymmetric import mldsa
            except ImportError:
                return None
            mldsa.MLDSA65PublicKey.from_public_bytes(public).verify(signature, message)
            return True
    except InvalidSignature:
        return False
    except ValueError:
        return False
    return None


def default_verifier() -> Verifier:
    """Windows CNG first, then the cryptography package."""
    cng = _cng_verifier() if os.name == "nt" else None

    def verify(algorithm: str, public: bytes, message: bytes, signature: bytes) -> Optional[bool]:
        if cng is not None:
            result = cng(algorithm, public, message, signature)
            if result is not None:
                return result
        return _verify_with_cryptography(algorithm, public, message, signature)
    return verify


@dataclass
class SignerCheck:
    algorithm: str
    key_id: str
    valid: Optional[bool]          # None: could not be checked here
    detail: str = ""

    @property
    def name(self) -> str:
        return ALGORITHM_NAMES.get(self.algorithm, self.algorithm)

    def to_dict(self) -> Dict[str, Any]:
        return {"algorithm": self.name, "key_id": self.key_id, "valid": self.valid, "detail": self.detail}


def signers_of(cbom: Dict[str, Any]) -> List[Dict[str, Any]]:
    signature = cbom.get("signature")
    if not isinstance(signature, dict):
        return []
    if isinstance(signature.get("signers"), list):
        return [s for s in signature["signers"] if isinstance(s, dict)]
    return [signature] if "value" in signature else []


def _public_key(cbom: Dict[str, Any], signer: Dict[str, Any]) -> bytes:
    algorithm = signer.get("algorithm")
    if algorithm == ES256:
        jwk = signer.get("publicKey") or {}
        if jwk.get("kty") != "EC" or jwk.get("crv") != "P-256":
            raise ValueError("ES256 signer without a P-256 public key")
        return b"\x04" + b64u_decode(jwk["x"]) + b64u_decode(jwk["y"])
    if algorithm == ML_DSA_65:
        for prop in (cbom.get("metadata") or {}).get("properties") or []:
            if (prop or {}).get("name") == MLDSA_PUBLIC_PROPERTY:
                public = base64.b64decode(prop.get("value", ""))
                if key_id(public) == signer.get("keyId"):
                    return public
        raise ValueError("ML-DSA-65 public key not found in metadata.properties")
    raise ValueError(f"unsupported algorithm {algorithm}")


def verify_cbom(cbom: Dict[str, Any], verifier: Optional[Verifier] = None) -> List[SignerCheck]:
    """Check every signer. A signer whose keyId does not match its public
    key, or whose signature does not verify, is invalid."""
    verifier = verifier or default_verifier()
    checks = []
    signers = signers_of(cbom)
    for signer in signers:
        algorithm = str(signer.get("algorithm", ""))
        kid = str(signer.get("keyId", ""))
        try:
            public = _public_key(cbom, signer)
            if key_id(public) != kid:
                checks.append(SignerCheck(algorithm, kid, False, "key ID does not match the public key"))
                continue
            doc = copy.deepcopy(cbom)
            doc["signature"] = {"signers": [{k: v for k, v in signer.items() if k != "value"}]} \
                if isinstance(cbom["signature"].get("signers"), list) else \
                {k: v for k, v in signer.items() if k != "value"}
            value = b64u_decode(str(signer.get("value", "")))
            result = verifier(algorithm, public, canonical(doc), value)
        except (ValueError, KeyError, TypeError) as exc:
            checks.append(SignerCheck(algorithm, kid, False, str(exc)))
            continue
        detail = {True: "valid", False: "signature does not match the content",
                  None: "not checked: no verifier for this algorithm here"}[result]
        checks.append(SignerCheck(algorithm, kid, result, detail))
    return checks


def describe(cbom: Dict[str, Any]) -> Dict[str, Any]:
    """Who signed the BOM, without verifying (cheap, for display)."""
    signers = [{"algorithm": ALGORITHM_NAMES.get(str(s.get("algorithm")), str(s.get("algorithm"))),
                "key_id": str(s.get("keyId", ""))} for s in signers_of(cbom)]
    return {"signed": bool(signers), "signers": signers}


# ------------------------------------------------- Windows key storage (CNG)

MS_KSP = "Microsoft Software Key Storage Provider"
KEY_NAMES = {ML_DSA_65: "Lightrider Veloce CBOM signing ML-DSA-65",
             ES256: "Lightrider Veloce CBOM signing ECDSA P-256"}
NTE_BAD_KEYSET = 0x80090016
NTE_NOT_SUPPORTED = 0x80090029
NTE_BAD_ALGID = 0x80090008
BCRYPT_ECDSA_PUBLIC_P256_MAGIC = 0x31534345
BCRYPT_MLDSA_PUBLIC_MAGIC = 0x4B505344


class CngError(OSError):
    def __init__(self, function: str, status: int):
        self.status = status & 0xFFFFFFFF
        super().__init__(f"{function} failed: 0x{self.status:08X}")


def parse_ecc_public_blob(blob: bytes) -> bytes:
    """BCRYPT_ECCKEY_BLOB (ECCPUBLICBLOB) -> 04||X||Y."""
    magic, size = struct.unpack_from("<II", blob)
    if magic != BCRYPT_ECDSA_PUBLIC_P256_MAGIC or size != 32 or len(blob) < 8 + 2 * size:
        raise ValueError("not an ECDSA P-256 public key blob")
    return b"\x04" + blob[8:8 + 2 * size]


def ecc_public_blob(public: bytes) -> bytes:
    return struct.pack("<II", BCRYPT_ECDSA_PUBLIC_P256_MAGIC, 32) + public[1:65]


def parse_pqdsa_public_blob(blob: bytes) -> bytes:
    """BCRYPT_PQDSA_KEY_BLOB (PQDSAPUBLICBLOB) for ML-DSA-65 -> the raw key."""
    magic, cb_set, cb_key = struct.unpack_from("<III", blob)
    parameter_set = blob[12:12 + cb_set].decode("utf-16-le").rstrip("\0")
    key = blob[12 + cb_set:12 + cb_set + cb_key]
    if magic != BCRYPT_MLDSA_PUBLIC_MAGIC or parameter_set != "65" or len(key) != MLDSA65_PUBLIC_BYTES:
        raise ValueError("not an ML-DSA-65 public key blob")
    return key


def pqdsa_public_blob(public: bytes) -> bytes:
    parameter_set = "65\0".encode("utf-16-le")
    return struct.pack("<III", BCRYPT_MLDSA_PUBLIC_MAGIC, len(parameter_set), len(public)) + parameter_set + public


class NcryptApi:
    """The NCrypt calls key storage needs (ctypes on Windows; tests pass a
    fake with the same methods)."""

    def __init__(self):
        import ctypes
        from ctypes import wintypes
        self._ctypes = ctypes
        system32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
        dll = ctypes.WinDLL(os.path.join(system32, "ncrypt.dll"))
        handle = ctypes.c_size_t                      # NCRYPT_HANDLE is ULONG_PTR
        self._handle = handle
        status = ctypes.c_long                         # SECURITY_STATUS
        prototypes = {
            "NCryptOpenStorageProvider": [ctypes.POINTER(handle), wintypes.LPCWSTR, wintypes.DWORD],
            "NCryptOpenKey": [handle, ctypes.POINTER(handle), wintypes.LPCWSTR, wintypes.DWORD, wintypes.DWORD],
            "NCryptCreatePersistedKey": [handle, ctypes.POINTER(handle), wintypes.LPCWSTR, wintypes.LPCWSTR,
                                         wintypes.DWORD, wintypes.DWORD],
            "NCryptSetProperty": [handle, wintypes.LPCWSTR, ctypes.c_void_p, wintypes.DWORD, wintypes.DWORD],
            "NCryptFinalizeKey": [handle, wintypes.DWORD],
            "NCryptExportKey": [handle, handle, wintypes.LPCWSTR, ctypes.c_void_p, ctypes.c_void_p,
                                wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.DWORD],
            "NCryptSignHash": [handle, ctypes.c_void_p, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
                               wintypes.DWORD, ctypes.POINTER(wintypes.DWORD), wintypes.DWORD],
            "NCryptFreeObject": [handle],
            "NCryptDeleteKey": [handle, wintypes.DWORD],
        }
        for name, args in prototypes.items():
            fn = getattr(dll, name)
            fn.argtypes = args
            fn.restype = status
            setattr(self, "_" + name, fn)
        self._dword = wintypes.DWORD

    def _check(self, name: str, status: int) -> None:
        if status != 0:
            raise CngError(name, status)

    def open_provider(self, name: str) -> int:
        h = self._handle()
        self._check("NCryptOpenStorageProvider", self._NCryptOpenStorageProvider(self._ctypes.byref(h), name, 0))
        return h.value

    def open_key(self, provider: int, name: str) -> int:
        h = self._handle()
        self._check("NCryptOpenKey", self._NCryptOpenKey(provider, self._ctypes.byref(h), name, 0, 0))
        return h.value

    def create_key(self, provider: int, algorithm: str, name: str) -> int:
        h = self._handle()
        self._check("NCryptCreatePersistedKey",
                    self._NCryptCreatePersistedKey(provider, self._ctypes.byref(h), algorithm, name, 0, 0))
        return h.value

    def set_string_property(self, key: int, prop: str, value: str) -> None:
        data = (value + "\0").encode("utf-16-le")
        buf = self._ctypes.create_string_buffer(data, len(data))
        self._check("NCryptSetProperty", self._NCryptSetProperty(key, prop, buf, len(data), 0))

    def finalize(self, key: int) -> None:
        self._check("NCryptFinalizeKey", self._NCryptFinalizeKey(key, 0))

    def export_public(self, key: int, blob_type: str) -> bytes:
        size = self._dword()
        self._check("NCryptExportKey", self._NCryptExportKey(key, 0, blob_type, None, None, 0,
                                                              self._ctypes.byref(size), 0))
        buf = self._ctypes.create_string_buffer(size.value)
        self._check("NCryptExportKey", self._NCryptExportKey(key, 0, blob_type, None, buf, size.value,
                                                              self._ctypes.byref(size), 0))
        return buf.raw[:size.value]

    def sign(self, key: int, data: bytes) -> bytes:
        size = self._dword()
        src = self._ctypes.create_string_buffer(data, len(data))
        self._check("NCryptSignHash", self._NCryptSignHash(key, None, src, len(data), None, 0,
                                                            self._ctypes.byref(size), 0))
        out = self._ctypes.create_string_buffer(size.value)
        self._check("NCryptSignHash", self._NCryptSignHash(key, None, src, len(data), out, size.value,
                                                            self._ctypes.byref(size), 0))
        return out.raw[:size.value]

    def free(self, handle: int) -> None:
        if handle:
            self._NCryptFreeObject(handle)

    def delete_key(self, key: int) -> None:
        self._check("NCryptDeleteKey", self._NCryptDeleteKey(key, 0))


@dataclass
class KeyStoreResult:
    keys: List[SigningKey] = field(default_factory=list)
    problems: List[str] = field(default_factory=list)


class WindowsKeyStore:
    """This user's CBOM signing keys in the Microsoft Software Key Storage
    Provider: opened, or created on first use (not exportable)."""

    SPECS = (
        # algorithm, CNG algorithm, parameter set, public blob type, parser
        (ML_DSA_65, "ML-DSA", "65", "PQDSAPUBLICBLOB", parse_pqdsa_public_blob),
        (ES256, "ECDSA_P256", None, "ECCPUBLICBLOB", parse_ecc_public_blob),
    )

    def __init__(self, api: Optional[Any] = None):
        self._api = api
        self._handles: List[int] = []

    @property
    def api(self):
        if self._api is None:
            self._api = NcryptApi()
        return self._api

    def _open_or_create(self, provider: int, name: str, cng_alg: str, parameter_set: Optional[str]) -> Tuple[int, bool]:
        try:
            return self.api.open_key(provider, name), False
        except CngError as exc:
            if exc.status != NTE_BAD_KEYSET:
                raise
        key = self.api.create_key(provider, cng_alg, name)
        try:
            if parameter_set:
                self.api.set_string_property(key, "ParameterSetName", parameter_set)
            self.api.finalize(key)
        except Exception:
            try:
                self.api.delete_key(key)        # frees the handle too
            except Exception:
                self.api.free(key)
            raise
        return key, True

    def load(self) -> KeyStoreResult:
        result = KeyStoreResult()
        try:
            provider = self.api.open_provider(MS_KSP)
        except (OSError, AttributeError) as exc:
            result.problems.append(f"Windows key storage unavailable: {exc}")
            return result
        self._handles.append(provider)
        for algorithm, cng_alg, parameter_set, blob_type, parse in self.SPECS:
            label = ALGORITHM_NAMES[algorithm]
            try:
                key, _created = self._open_or_create(provider, KEY_NAMES[algorithm], cng_alg, parameter_set)
            except OSError as exc:
                if getattr(exc, "status", None) in (NTE_NOT_SUPPORTED, NTE_BAD_ALGID):
                    result.problems.append(f"{label}: not supported by this Windows (needs a Windows "
                                           "with post-quantum CNG)")
                else:
                    result.problems.append(f"{label}: {exc}")
                continue
            self._handles.append(key)
            try:
                public = parse(self.api.export_public(key, blob_type))
            except (OSError, ValueError, struct.error) as exc:
                result.problems.append(f"{label}: public key not readable: {exc}")
                continue
            if algorithm == ES256:
                sign = (lambda h: lambda data: self.api.sign(h, hashlib.sha256(data).digest()))(key)
            else:
                sign = (lambda h: lambda data: self.api.sign(h, data))(key)   # pure ML-DSA, empty context
            result.keys.append(SigningKey(algorithm, public, sign, store=f"Windows key storage ({MS_KSP})"))
        return result

    def close(self) -> None:
        for handle in reversed(self._handles):
            try:
                self.api.free(handle)
            except Exception:
                pass
        self._handles.clear()


def _cng_verifier() -> Optional[Verifier]:
    """BCrypt verification (Windows): ECDSA P-256 and, where Windows has it, ML-DSA."""
    try:
        import ctypes
        from ctypes import wintypes
        system32 = os.path.join(os.environ.get("SystemRoot", r"C:\Windows"), "System32")
        bcrypt = ctypes.WinDLL(os.path.join(system32, "bcrypt.dll"))
    except (OSError, AttributeError, ImportError):
        return None
    handle = ctypes.c_void_p
    bcrypt.BCryptOpenAlgorithmProvider.argtypes = [ctypes.POINTER(handle), wintypes.LPCWSTR, wintypes.LPCWSTR, wintypes.ULONG]
    bcrypt.BCryptImportKeyPair.argtypes = [handle, handle, wintypes.LPCWSTR, ctypes.POINTER(handle),
                                           ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG]
    bcrypt.BCryptVerifySignature.argtypes = [handle, ctypes.c_void_p, ctypes.c_void_p, wintypes.ULONG,
                                             ctypes.c_void_p, wintypes.ULONG, wintypes.ULONG]
    bcrypt.BCryptDestroyKey.argtypes = [handle]
    bcrypt.BCryptCloseAlgorithmProvider.argtypes = [handle, wintypes.ULONG]
    for fn in ("BCryptOpenAlgorithmProvider", "BCryptImportKeyPair", "BCryptVerifySignature",
               "BCryptDestroyKey", "BCryptCloseAlgorithmProvider"):
        getattr(bcrypt, fn).restype = ctypes.c_long
    STATUS_INVALID_SIGNATURE = 0xC000A000

    def verify(algorithm: str, public: bytes, message: bytes, signature: bytes) -> Optional[bool]:
        if algorithm == ES256:
            alg_id, blob_type, blob, data = "ECDSA_P256", "ECCPUBLICBLOB", ecc_public_blob(public), \
                hashlib.sha256(message).digest()
        elif algorithm == ML_DSA_65:
            alg_id, blob_type, blob, data = "ML-DSA", "PQDSAPUBLICBLOB", pqdsa_public_blob(public), message
        else:
            return None
        alg, key = handle(), handle()
        if bcrypt.BCryptOpenAlgorithmProvider(ctypes.byref(alg), alg_id, None, 0) != 0:
            return None                         # this Windows has no such algorithm
        try:
            blob_buf = ctypes.create_string_buffer(blob, len(blob))
            if bcrypt.BCryptImportKeyPair(alg, None, blob_type, ctypes.byref(key), blob_buf, len(blob), 0) != 0:
                return False
            try:
                data_buf = ctypes.create_string_buffer(data, len(data))
                sig_buf = ctypes.create_string_buffer(signature, len(signature))
                status = bcrypt.BCryptVerifySignature(key, None, data_buf, len(data), sig_buf, len(signature), 0)
                if status == 0:
                    return True
                if (status & 0xFFFFFFFF) == STATUS_INVALID_SIGNATURE:
                    return False
                return False
            finally:
                bcrypt.BCryptDestroyKey(key)
        finally:
            bcrypt.BCryptCloseAlgorithmProvider(alg, 0)
    return verify


# ------------------------------------------------------------------ CLI

def main(argv: Optional[Sequence[str]] = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    if len(args) != 1:
        print("usage: signing.py <cbom.cdx.json>", file=sys.stderr)
        return 2
    with open(args[0], encoding="utf-8") as handle:
        cbom = json.load(handle)
    checks = verify_cbom(cbom)
    if not checks:
        print("not signed")
        return 1
    for check in checks:
        state = {True: "VALID", False: "INVALID", None: "NOT CHECKED"}[check.valid]
        print(f"{state:12} {check.name:12} key {check.key_id}  {check.detail}")
    if any(c.valid is False for c in checks):
        return 1
    return 0 if all(c.valid for c in checks) else 3


if __name__ == "__main__":
    sys.exit(main())
