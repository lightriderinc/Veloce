"""CycloneDX 1.6 CBOM for import into AQtive Guard and other CBOM consumers.

qSearch's own cbom.cdx.json is schema-valid but sparse. This module builds
the CBOM again from the filtered run and adds what importers key on:

* a serialNumber (urn:uuid, stable per scan) and a metadata timestamp
* the scanned host as metadata.component
* bom-ref on every component
* algorithmProperties: primitive, parameter set, curve, crypto functions,
  classical and NIST quantum security levels, plus the OID where one exists
* libraries as "library" components, TLS as protocol assets, host policy
  observations as metadata properties instead of fake algorithms
* evidence occurrences with the line number in its own field
"""

from __future__ import annotations

import datetime as _dt
import re
import uuid
from typing import Any, Dict, List, Optional, Tuple

from . import __version__
from .model import Run

# qSearch label -> standard algorithm name, the naming CBOM tools use (IBM
# Sonar Cryptography, whose CycloneDX 1.6 output AQtive Guard validated, writes
# "EC-secp256r1", "Ed25519", "SHA-512"). The qSearch label stays as a property.
_CANONICAL = {
    "ECDSA/ECDH P-256": "EC-secp256r1",
    "ECDSA/ECDH P-384": "EC-secp384r1",
    "EC (ECDSA/ECDH)": "EC",
    "ML-KEM (Kyber)": "ML-KEM",
    "ML-DSA (Dilithium)": "ML-DSA",
    "X25519MLKEM768 hybrid": "X25519MLKEM768",
    "SecP384r1MLKEM1024 hybrid": "SecP384r1MLKEM1024",
    "SecP256r1MLKEM768 hybrid": "SecP256r1MLKEM768",
    "ECDSA P-256": "EC-secp256r1",
    "ECDSA P-384": "EC-secp384r1",
    "RSA/EC (library keygen)": "RSA/EC keygen",
}

# standard name -> (primitive, parameterSetIdentifier, curve, cryptoFunctions,
#                   classicalSecurityLevel, nistQuantumSecurityLevel, oid)
# Only values that are certain are filled in; None means "leave it out".
_EC_PUBLIC_KEY = "1.2.840.10045.2.1"
_ALGORITHMS: Dict[str, Tuple] = {
    "RSA": ("pke", None, None, None, None, 0, "1.2.840.113549.1.1.1"),
    "RSA-2048": ("pke", "2048", None, None, 112, 0, "1.2.840.113549.1.1.1"),
    "RSA-3072": ("pke", "3072", None, None, 128, 0, "1.2.840.113549.1.1.1"),
    "RSA-4096": ("pke", "4096", None, None, None, 0, "1.2.840.113549.1.1.1"),
    "RSA + Ed25519": ("other", None, None, None, None, 0, None),
    "RSA/EC keygen": ("other", None, None, ["keygen"], None, 0, None),
    "EC-secp256r1": ("pke", None, "secp256r1", None, 128, 0, _EC_PUBLIC_KEY),
    "EC-secp384r1": ("pke", None, "secp384r1", None, 192, 0, _EC_PUBLIC_KEY),
    "EC": ("pke", None, None, None, None, 0, _EC_PUBLIC_KEY),
    "ECDSA": ("signature", None, None, ["sign", "verify"], None, 0, None),
    "ECDH": ("key-agree", None, None, ["keyderive"], None, 0, "1.3.132.1.12"),
    "DH": ("key-agree", None, None, ["keyderive"], None, 0, "1.2.840.10046.2.1"),
    "X25519": ("key-agree", None, "Curve25519", ["keyderive"], 128, 0, "1.3.101.110"),
    "Ed25519": ("signature", None, "Edwards25519", ["sign", "verify"], 128, 0, "1.3.101.112"),
    "Ed448": ("signature", None, "Edwards448", ["sign", "verify"], 224, 0, "1.3.101.113"),
    "MD5": ("hash", None, None, ["digest"], None, 0, "1.2.840.113549.2.5"),
    "RC4": ("stream-cipher", None, None, ["encrypt", "decrypt"], None, 0, "1.2.840.113549.3.4"),
    "3DES": ("block-cipher", "168", None, ["encrypt", "decrypt"], 112, 0, "1.2.840.113549.3.7"),
    "ML-KEM": ("kem", None, None, ["keygen", "encapsulate", "decapsulate"], None, None, None),
    "ML-KEM-512": ("kem", "512", None, ["keygen", "encapsulate", "decapsulate"], None, 1, "2.16.840.1.101.3.4.4.1"),
    "ML-KEM-768": ("kem", "768", None, ["keygen", "encapsulate", "decapsulate"], None, 3, "2.16.840.1.101.3.4.4.2"),
    "ML-KEM-1024": ("kem", "1024", None, ["keygen", "encapsulate", "decapsulate"], None, 5, "2.16.840.1.101.3.4.4.3"),
    "ML-DSA": ("signature", None, None, ["keygen", "sign", "verify"], None, None, None),
    "ML-DSA-44": ("signature", "44", None, ["keygen", "sign", "verify"], None, 2, "2.16.840.1.101.3.4.3.17"),
    "ML-DSA-65": ("signature", "65", None, ["keygen", "sign", "verify"], None, 3, "2.16.840.1.101.3.4.3.18"),
    "ML-DSA-87": ("signature", "87", None, ["keygen", "sign", "verify"], None, 5, "2.16.840.1.101.3.4.3.19"),
    "X25519MLKEM768": ("combiner", "768", None, ["keygen", "encapsulate", "decapsulate"], None, 3, None),
    "SecP384r1MLKEM1024": ("combiner", "1024", None, ["keygen", "encapsulate", "decapsulate"], None, 5, None),
    "SecP256r1MLKEM768": ("combiner", "768", None, ["keygen", "encapsulate", "decapsulate"], None, 3, None),
    "DSA": ("signature", None, None, ["sign", "verify"], None, 0, "1.2.840.10040.4.1"),
    "SLH-DSA": ("signature", None, None, ["keygen", "sign", "verify"], None, None, None),
    "DES": ("block-cipher", "56", None, ["encrypt", "decrypt"], None, 0, "1.3.14.3.2.7"),
    "RC2": ("block-cipher", None, None, ["encrypt", "decrypt"], None, 0, "1.2.840.113549.3.2"),
    "MD4": ("hash", None, None, ["digest"], None, 0, "1.2.840.113549.2.4"),
    "MD2": ("hash", None, None, ["digest"], None, 0, "1.2.840.113549.2.2"),
}

KEY_SERVICE = "key material at rest"
CERT_SERVICE_PREFIX = "authentication (X.509"
MAX_KEYS = 1000
MAX_CERTS = 2000
MAX_OCCURRENCES = 64


# Algorithms qSearch reads from the operating system (registered, not
# necessarily used) carry a prefix: "Windows CNG algorithm: ECDH_P256",
# "kernel algorithm: ecdsa-nist-p256". In the CBOM they join the component
# of the same standard algorithm; the prefixed name stays as a property.
_REGISTERED_PREFIXES = ("windows cng algorithm: ", "kernel algorithm: ")


def _registered_name(name: str) -> Optional[str]:
    u = name.strip().upper()
    for prefixes, standard in (
        (("ML-KEM", "MLKEM"), "ML-KEM"),
        (("ML-DSA", "MLDSA"), "ML-DSA"),
        (("SLH-DSA",), "SLH-DSA"),
        (("PKCS1",), "RSA"),
        (("ECDH",), "ECDH"),
        (("ECDSA",), "ECDSA"),
        (("CURVE25519",), "X25519"),
        (("ED25519",), "Ed25519"),
        (("ED448",), "Ed448"),
        (("DES3", "3DES"), "3DES"),
    ):
        if u.startswith(prefixes):
            return standard
    return {"RSA": "RSA", "RSA_SIGN": "RSA", "DH": "DH", "DSA": "DSA", "DES": "DES", "DESX": "DES",
            "RC4": "RC4", "ARC4": "RC4", "RC2": "RC2", "MD5": "MD5", "MD4": "MD4", "MD2": "MD2"}.get(u)


def canonical_name(label: str) -> str:
    if label in _CANONICAL:
        return _CANONICAL[label]
    low = label.lower()
    for prefix in _REGISTERED_PREFIXES:
        if low.startswith(prefix):
            return _registered_name(label[len(prefix):]) or label
    return label


_LIBRARY_NAMES = {"wolfssl", "mbed tls", "pyca/cryptography", "openssl", "boringssl", "libressl", "bouncy castle"}


def asset_kind(asset: Dict[str, Any]) -> str:
    """library | protocol | certificate | policy | algorithm"""
    name = asset["name"]
    low = name.lower()
    if asset.get("asset_type") == "library" or low.startswith("library:") or low in _LIBRARY_NAMES:
        return "library"
    if low.startswith("tls") or low.startswith("ssh") or asset.get("asset_type") == "protocol":
        return "protocol"
    if "certificate" in low or asset.get("asset_type") == "certificate":
        return "certificate"
    if asset.get("classification") == "context" and (
            "policy" in low or low.startswith(("windows cng:", "kernel crypto api:", "kernel fips mode"))):
        return "policy"
    return "algorithm"


def _occurrences(locations: List[str]) -> List[Dict[str, Any]]:
    out = []
    for loc in locations:
        head, sep, tail = loc.rpartition(":")
        if sep and tail.isdigit() and len(tail) <= 9 and ("/" in head or "\\" in head):
            out.append({"location": head, "line": int(tail)})
        else:
            out.append({"location": loc})
    return out


def _finding_occurrence(f) -> Dict[str, Any]:
    occ: Dict[str, Any] = {"location": f.location}
    if f.line:
        occ["line"] = f.line
    context = f.evidence if f.evidence.startswith("sha256:") else f.detail
    if context:
        occ["additionalContext"] = context[:200]
    return occ


def _occurrences_for(findings) -> List[Dict[str, Any]]:
    out, seen = [], set()
    for f in findings:
        key = (f.location, f.line)
        if key in seen:
            continue
        seen.add(key)
        out.append(_finding_occurrence(f))
        if len(out) >= MAX_OCCURRENCES:
            break
    return out


def _properties(asset: Dict[str, Any]) -> List[Dict[str, str]]:
    props = [
        ("veloce:classification", asset.get("classification", "")),
        ("veloce:risk", asset.get("risk", "")),
        ("veloce:priority", asset.get("priority", "")),
        ("veloce:occurrences", str(asset.get("occurrences", 0))),
        ("veloce:services", "; ".join(asset.get("services", []))),
        ("veloce:target", asset.get("target", "")),
    ]
    return [{"name": k, "value": v} for k, v in props if v]


def _algorithm_properties(name: str) -> Tuple[Dict[str, Any], Optional[str]]:
    spec = _ALGORITHMS.get(name)
    if spec is None:
        return {"primitive": "unknown"}, None
    primitive, pset, curve, functions, classical, quantum, oid = spec
    props: Dict[str, Any] = {"primitive": primitive}
    if pset:
        props["parameterSetIdentifier"] = pset
    if curve:
        props["curve"] = curve
    if functions:
        props["cryptoFunctions"] = list(functions)
    if classical is not None:
        props["classicalSecurityLevel"] = classical
    if quantum is not None:
        props["nistQuantumSecurityLevel"] = quantum
    return props, oid


def _ref(prefix: str, name: str, used: set) -> str:
    base = f"{prefix}:" + re.sub(r"[^A-Za-z0-9._-]+", "-", name).strip("-").lower()
    ref, n = base, 2
    while ref in used:
        ref, n = f"{base}-{n}", n + 1
    used.add(ref)
    return ref


def serial_number(scan_id: str) -> str:
    return "urn:uuid:" + str(uuid.uuid5(uuid.NAMESPACE_URL, f"https://lightriderinc.com/veloce/scan/{scan_id}"))


def _merge_assets(group: List[Dict[str, Any]]) -> Dict[str, Any]:
    """One CBOM entry for qSearch labels that share a standard name."""
    if len(group) == 1:
        return dict(group[0], labels=[group[0]["name"]])
    order = {"P1": 1, "P2": 2, "P3": 3}
    risk_order = {"high": 1, "medium": 2, "low": 3, "info": 4}
    merged = dict(group[0])
    merged.update({
        "occurrences": sum(int(a.get("occurrences", 0)) for a in group),
        "priority": min((a.get("priority", "none") for a in group), key=lambda p: order.get(p, 9)),
        "risk": min((a.get("risk", "") for a in group), key=lambda r: risk_order.get(r, 9)),
        "services": sorted({s for a in group for s in a.get("services", [])}),
        "target": next((a.get("target") for a in group if a.get("target")), ""),
        "labels": [a["name"] for a in group],
    })
    return merged


def build_cbom(run: Run) -> Dict[str, Any]:
    used: set = set()
    components: List[Dict[str, Any]] = []
    dependencies: Dict[str, List[str]] = {}
    host_props: List[Dict[str, str]] = []

    by_label: Dict[str, List[Any]] = {}
    for f in run.findings:
        by_label.setdefault(f.algorithm, []).append(f)

    # Algorithms sharing a standard name become one component.
    grouped: Dict[str, List[Dict[str, Any]]] = {}
    order: List[str] = []
    for asset in run.assets:
        key = canonical_name(asset["name"]) if asset_kind(asset) == "algorithm" else "\x00" + asset["name"]
        if key not in grouped:
            grouped[key] = []
            order.append(key)
        grouped[key].append(asset)

    algorithm_ref: Dict[str, str] = {}   # qSearch label -> bom-ref of its component
    for key in order:
        asset = _merge_assets(grouped[key])
        kind = asset_kind(asset)
        findings = [f for label in asset["labels"] for f in by_label.get(label, [])]
        occurrences = _occurrences_for(findings) if findings else _occurrences(asset.get("locations", []))
        if kind == "policy":
            host_props.append({"name": "veloce:host:" + re.sub(r"\W+", "_", asset["name"].split(":")[0].lower()).strip("_"),
                               "value": asset["name"].split(":", 1)[-1].strip()})
            continue
        if kind == "library":
            name = asset["name"].split(":", 1)[1].strip() if asset["name"].lower().startswith("library:") else asset["name"]
            comp: Dict[str, Any] = {"type": "library", "bom-ref": _ref("lib", name, used), "name": name}
        elif kind == "protocol":
            comp = {
                "type": "cryptographic-asset",
                "bom-ref": _ref("protocol", asset["name"], used),
                "name": asset["name"],
                "cryptoProperties": {
                    "assetType": "protocol",
                    "protocolProperties": {"type": "ssh" if asset["name"].lower().startswith("ssh") else "tls"},
                },
            }
        elif kind == "certificate":
            comp = {
                "type": "cryptographic-asset",
                "bom-ref": _ref("cert", asset["name"], used),
                "name": asset["name"],
                "cryptoProperties": {"assetType": "certificate"},
            }
        else:
            name = canonical_name(asset["name"])
            algo, oid = _algorithm_properties(name)
            crypto: Dict[str, Any] = {"assetType": "algorithm", "algorithmProperties": algo}
            if oid:
                crypto["oid"] = oid
            comp = {
                "type": "cryptographic-asset",
                "bom-ref": _ref("crypto", name, used),
                "name": name,
                "cryptoProperties": crypto,
            }
            for label in asset["labels"]:
                algorithm_ref[label] = comp["bom-ref"]
        props = _properties(asset)
        if any(label != comp["name"] for label in asset["labels"]):
            props.append({"name": "veloce:qsearch_name", "value": "; ".join(asset["labels"])})
        if props:
            comp["properties"] = props
        if occurrences:
            comp["evidence"] = {"occurrences": occurrences}
        components.append(comp)

    components += _key_components(run, algorithm_ref, used, dependencies)
    components += _certificate_components(run, algorithm_ref, used, dependencies)

    timestamp = _dt.datetime.fromtimestamp(run.generated_unix or 0, tz=_dt.timezone.utc)
    summary = run.summary()
    meta_props = [
        {"name": "veloce:scan_id", "value": run.scan_id},
        {"name": "veloce:scan_root", "value": run.scan_root},
        {"name": "veloce:files_scanned", "value": str(run.files_scanned)},
        {"name": "veloce:readiness_percent", "value": str(summary["readiness_percent"])},
        {"name": "veloce:quantum_vulnerable", "value": str(summary["quantum_vulnerable"])},
        {"name": "veloce:pqc_ready", "value": str(summary["pqc_ready"])},
        {"name": "veloce:excluded_report_findings", "value": str(run.excluded_report_findings)},
    ] + host_props
    return {
        "$schema": "http://cyclonedx.org/schema/bom-1.6.schema.json",
        "bomFormat": "CycloneDX",
        "specVersion": "1.6",
        "serialNumber": serial_number(run.scan_id),
        "version": 1,
        "metadata": {
            "timestamp": timestamp.strftime("%Y-%m-%dT%H:%M:%SZ"),
            "tools": {
                "components": [
                    {"type": "application", "author": "Lightrider Inc", "name": "qSearch", "version": run.tool_version or "unknown"},
                    {"type": "application", "author": "Lightrider Inc", "name": "Veloce Desktop", "version": __version__},
                ]
            },
            "component": {"type": "device", "bom-ref": "host", "name": run.host},
            "properties": meta_props,
        },
        "components": components,
        **({"dependencies": [{"ref": ref, "dependsOn": sorted(set(deps))}
                             for ref, deps in dependencies.items()]} if dependencies else {}),
    }


def _short(text: str) -> str:
    import hashlib

    return hashlib.sha256(text.encode("utf-8")).hexdigest()[:16]


def _key_components(run: Run, algorithm_ref: Dict[str, str], used: set,
                    dependencies: Dict[str, List[str]]) -> List[Dict[str, Any]]:
    """Private keys stored in files, linked to their algorithm (as IBM's
    Sonar Cryptography models keys: related-crypto-material -> algorithm)."""
    out: List[Dict[str, Any]] = []
    seen: Dict[str, Dict[str, Any]] = {}
    for f in run.findings:
        if f.service != KEY_SERVICE:
            continue
        key = f"{f.location}\x1f{f.algorithm}"
        if key in seen:
            continue
        if len(out) >= MAX_KEYS:
            break
        ref = _ref("key", _short(key), used)
        material: Dict[str, Any] = {"type": "private-key"}
        alg = algorithm_ref.get(f.algorithm)
        if alg:
            material["algorithmRef"] = alg
        comp = {
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": f"private-key@{ref.split(':', 1)[1]}",
            "cryptoProperties": {"assetType": "related-crypto-material",
                                 "relatedCryptoMaterialProperties": material},
            "evidence": {"occurrences": [_finding_occurrence(f)]},
            "properties": [{"name": "veloce:classification", "value": f.classification},
                           {"name": "veloce:priority", "value": f.priority}],
        }
        if alg:
            dependencies.setdefault(ref, []).append(alg)
        seen[key] = comp
        out.append(comp)
    return out


def _certificate_components(run: Run, algorithm_ref: Dict[str, str], used: set,
                            dependencies: Dict[str, List[str]]) -> List[Dict[str, Any]]:
    """One certificate per fingerprint, with every file it was found in and
    a dependency on its public-key algorithm."""
    certs: Dict[str, Dict[str, Any]] = {}
    for f in run.findings:
        if not (f.service.startswith(CERT_SERVICE_PREFIX) and f.evidence.startswith("sha256:")):
            continue
        entry = certs.get(f.evidence)
        if entry is None:
            if len(certs) >= MAX_CERTS:
                continue
            entry = certs[f.evidence] = {"findings": [], "algorithms": []}
        entry["findings"].append(f)
        if f.algorithm not in entry["algorithms"]:
            entry["algorithms"].append(f.algorithm)
    out: List[Dict[str, Any]] = []
    for fingerprint, entry in certs.items():
        first = entry["findings"][0]
        ref = _ref("cert", fingerprint.split(":", 1)[1][:16], used)
        extension = first.location.rsplit(".", 1)[-1].lower() if "." in first.location[-6:] else ""
        cert_props: Dict[str, Any] = {"certificateFormat": "X.509"}
        if extension:
            cert_props["certificateExtension"] = extension
        locations, seen = [], set()
        for f in entry["findings"]:
            if f.location not in seen:
                seen.add(f.location)
                locations.append({"location": f.location, "additionalContext": fingerprint})
            if len(locations) >= 16:
                break
        props = [{"name": "veloce:fingerprint", "value": fingerprint},
                 {"name": "veloce:classification", "value": first.classification}]
        known = [a for a in entry["algorithms"] if a in algorithm_ref]
        if known:
            props.append({"name": "veloce:public_key_algorithm", "value": "; ".join(canonical_name(a) for a in known)})
            dependencies.setdefault(ref, []).extend(algorithm_ref[a] for a in known)
        out.append({
            "type": "cryptographic-asset",
            "bom-ref": ref,
            "name": f"certificate@{fingerprint.split(':', 1)[1][:16]}",
            "cryptoProperties": {"assetType": "certificate", "certificateProperties": cert_props},
            "evidence": {"occurrences": locations},
            "properties": props,
        })
    return out


def validate(cbom: Dict[str, Any]) -> Tuple[str, str]:
    """Strict CycloneDX 1.6 schema check: ("valid"|"invalid"|"skipped", detail).

    Needs the optional cyclonedx-python-lib[json-validation] package.
    """
    try:
        import json

        from cyclonedx.schema import SchemaVersion
        from cyclonedx.validation.json import JsonStrictValidator
    except ImportError:
        return "skipped", "install cyclonedx-python-lib[json-validation] to validate"
    error = JsonStrictValidator(SchemaVersion.V1_6).validate_str(json.dumps(cbom))
    if error is None:
        return "valid", "CycloneDX 1.6 strict schema"
    return "invalid", str(error).splitlines()[0]
