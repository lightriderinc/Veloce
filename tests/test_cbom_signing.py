"""Signed CBOMs: JSF multi-signature (ML-DSA-65 + ES256) over RFC 8785
canonical JSON, keys in Windows key storage (a fake NCrypt here; the real
signatures are made and checked with the cryptography package)."""
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).parent))

from desktop.veloce_connect import signing  # noqa: E402
from desktop.veloce_connect.cbom import validate  # noqa: E402

crypto = pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
from cryptography.hazmat.primitives import hashes, serialization  # noqa: E402
from cryptography.hazmat.primitives.asymmetric import ec, mldsa  # noqa: E402
from cryptography.hazmat.primitives.asymmetric.utils import Prehashed, decode_dss_signature  # noqa: E402


def _rs(der: bytes) -> bytes:
    r, s = decode_dss_signature(der)
    return r.to_bytes(32, "big") + s.to_bytes(32, "big")


def software_keys():
    ml = mldsa.MLDSA65PrivateKey.generate()
    ecc = ec.generate_private_key(ec.SECP256R1())
    ec_public = ecc.public_key().public_bytes(serialization.Encoding.X962,
                                              serialization.PublicFormat.UncompressedPoint)
    return [
        signing.SigningKey(signing.ML_DSA_65, ml.public_key().public_bytes_raw(), ml.sign, "test"),
        signing.SigningKey(signing.ES256, ec_public,
                           lambda data: _rs(ecc.sign(data, ec.ECDSA(hashes.SHA256()))), "test"),
    ]


def sample_cbom():
    return {
        "bomFormat": "CycloneDX", "specVersion": "1.6",
        "serialNumber": "urn:uuid:3e671687-395b-41f5-a30f-a58921a69b79", "version": 1,
        "metadata": {"timestamp": "2026-12-11T00:00:00Z",
                     "properties": [{"name": "veloce:host", "value": "LAPTOP-83SNB9H1"}]},
        "components": [{"type": "cryptographic-asset", "name": "RSA-2048", "bom-ref": "crypto/rsa-2048",
                        "cryptoProperties": {"assetType": "algorithm",
                                             "algorithmProperties": {"primitive": "pke"}}}],
    }


# ------------------------------------------------------------- RFC 8785

def test_canonical_json_follows_rfc_8785():
    # RFC 8785 3.2.2.3: numbers as ECMAScript prints them.
    for value, text in ((1e30, "1e+30"), (4.50, "4.5"), (2e-3, "0.002"), (1e-27, "1e-27"),
                        (0.000001, "0.000001"), (1e-7, "1e-7"), (1e21, "1e+21"), (1e20, "100000000000000000000"),
                        (-0.0, "0"), (333333333.33333329, "333333333.3333333"), (5, "5"), (-12, "-12")):
        assert signing._number(value) == text, value
    # RFC 8785 3.2.3: keys sorted by UTF-16 code units (the emoji's surrogate
    # D83D sorts before U+FB33), strings with minimal escaping.
    doc = {"€": "Euro Sign", "\r": "Carriage Return", "דּ": "Hebrew Letter Dalet With Dagesh",
           "1": "One", "\U0001F600": "Emoji: Grinning Face", "\u0080": "Control", "ö": "Latin Small Letter O With Diaeresis"}
    order = [k for k in json.loads(signing.canonical(doc).decode("utf-8"))]
    assert order == ["\r", "1", "\u0080", "ö", "€", "\U0001F600", "דּ"]
    assert signing.canonical({"b": [True, None, "x\n\u001f"], "a": 1}) == b'{"a":1,"b":[true,null,"x\\n\\u001f"]}'


# --------------------------------------------------------------- JSF

def test_signed_cbom_verifies_and_detects_changes():
    keys = software_keys()
    signed = signing.sign_cbom(sample_cbom(), keys)
    signers = signed["signature"]["signers"]
    assert [s["algorithm"] for s in signers] == [signing.ML_DSA_65, "ES256"]
    assert signers[1]["publicKey"]["kty"] == "EC" and "publicKey" not in signers[0]
    assert all(s["keyId"] == k.key_id for s, k in zip(signers, keys))
    assert len(signing.b64u_decode(signers[0]["value"])) == signing.MLDSA65_SIGNATURE_BYTES
    assert validate(signed)[0] in ("valid", "skipped")      # still CycloneDX 1.6 (with JSF)
    checks = signing.verify_cbom(signed)
    assert [(c.name, c.valid) for c in checks] == [("ML-DSA-65", True), ("ECDSA P-256", True)]
    # Any change to the content: both signatures fail.
    tampered = json.loads(json.dumps(signed))
    tampered["components"][0]["name"] = "ML-KEM-768"
    assert [c.valid for c in signing.verify_cbom(tampered)] == [False, False]
    # A swapped ML-DSA public key no longer matches its key ID.
    swapped = json.loads(json.dumps(signed))
    other = software_keys()[0].public
    for prop in swapped["metadata"]["properties"]:
        if prop["name"] == signing.MLDSA_PUBLIC_PROPERTY:
            prop["value"] = __import__("base64").b64encode(other).decode()
    assert signing.verify_cbom(swapped)[0].valid is False
    # Formatting does not matter (canonical JSON): a re-indented copy verifies.
    assert all(c.valid for c in signing.verify_cbom(json.loads(json.dumps(signed, indent=4))))
    # Signing again replaces the signature and the public-key property.
    again = signing.sign_cbom(signed, keys)
    names = [p["name"] for p in again["metadata"]["properties"]]
    assert names.count(signing.MLDSA_PUBLIC_PROPERTY) == 1 and "veloce:host" in names
    assert len(again["signature"]["signers"]) == 2 and all(c.valid for c in signing.verify_cbom(again))
    assert signing.verify_cbom(sample_cbom()) == []
    assert signing.describe(signed) == {"signed": True, "signers": [
        {"algorithm": "ML-DSA-65", "key_id": keys[0].key_id}, {"algorithm": "ECDSA P-256", "key_id": keys[1].key_id}]}


def test_verify_command(tmp_path, capsys):
    path = tmp_path / "cbom.cdx.json"
    path.write_text(json.dumps(signing.sign_cbom(sample_cbom(), software_keys()), indent=2))
    assert signing.main([str(path)]) == 0
    assert capsys.readouterr().out.count("VALID") == 2
    doc = json.loads(path.read_text())
    doc["metadata"]["timestamp"] = "2027-01-01T00:00:00Z"
    path.write_text(json.dumps(doc))
    assert signing.main([str(path)]) == 1 and "INVALID" in capsys.readouterr().out
    path.write_text(json.dumps(sample_cbom()))
    assert signing.main([str(path)]) == 1 and "not signed" in capsys.readouterr().out


# -------------------------------------------------- Windows key storage

class FakeNcrypt:
    """NCrypt as WindowsKeyStore calls it: keys persist by name between
    loads; ML-DSA can be made unsupported."""

    def __init__(self, mldsa_supported=True):
        self.persisted = {}            # name -> (cng algorithm, private key)
        self.handles = {}
        self.calls = []
        self.mldsa_supported = mldsa_supported
        self._next = 100

    def _handle(self, value):
        self._next += 1
        self.handles[self._next] = value
        return self._next

    def open_provider(self, name):
        assert name == signing.MS_KSP
        return self._handle(("provider",))

    def open_key(self, provider, name):
        self.calls.append(("open", name))
        if name not in self.persisted:
            raise signing.CngError("NCryptOpenKey", signing.NTE_BAD_KEYSET)
        return self._handle(("key", name))

    def create_key(self, provider, algorithm, name):
        self.calls.append(("create", algorithm, name))
        if algorithm == "ML-DSA" and not self.mldsa_supported:
            raise signing.CngError("NCryptCreatePersistedKey", signing.NTE_NOT_SUPPORTED)
        self.handles_pending = (algorithm, name)
        return self._handle(("new", algorithm, name, {}))

    def set_string_property(self, key, prop, value):
        assert self.handles[key][0] == "new" and prop == "ParameterSetName" and value == "65"
        self.handles[key][3][prop] = value

    def finalize(self, key):
        _, algorithm, name, props = self.handles[key]
        private = mldsa.MLDSA65PrivateKey.generate() if algorithm == "ML-DSA" else ec.generate_private_key(ec.SECP256R1())
        self.persisted[name] = (algorithm, private)
        self.handles[key] = ("key", name)

    def export_public(self, key, blob_type):
        algorithm, private = self.persisted[self.handles[key][1]]
        if blob_type == "PQDSAPUBLICBLOB":
            return signing.pqdsa_public_blob(private.public_key().public_bytes_raw())
        point = private.public_key().public_bytes(serialization.Encoding.X962,
                                                  serialization.PublicFormat.UncompressedPoint)
        return signing.ecc_public_blob(point)

    def sign(self, key, data):
        algorithm, private = self.persisted[self.handles[key][1]]
        if algorithm == "ML-DSA":
            return private.sign(data)
        assert len(data) == 32                         # NCrypt signs the SHA-256 digest
        return _rs(private.sign(data, ec.ECDSA(Prehashed(hashes.SHA256()))))

    def free(self, handle):
        self.handles.pop(handle, None)

    def delete_key(self, key):
        self.handles.pop(key, None)


def test_windows_key_store_creates_once_and_signs():
    api = FakeNcrypt()
    store = signing.WindowsKeyStore(api)
    first = store.load()
    assert [k.name for k in first.keys] == ["ML-DSA-65", "ECDSA P-256"] and not first.problems
    signed = signing.sign_cbom(sample_cbom(), first.keys)
    store.close()
    assert not api.handles                              # every handle freed
    assert [c.valid for c in signing.verify_cbom(signed)] == [True, True]
    # Next scan: the same keys are opened, none created.
    api.calls.clear()
    second = signing.WindowsKeyStore(api).load()
    assert [c[0] for c in api.calls] == ["open", "open"]
    assert [k.key_id for k in second.keys] == [k.key_id for k in first.keys]
    # Blob layouts: header, then the parameter set "65\0" in UTF-16, then the key.
    blob = signing.pqdsa_public_blob(first.keys[0].public)
    assert blob[:12] == b"\x44\x53\x50\x4b\x06\x00\x00\x00\xa0\x07\x00\x00"
    assert signing.parse_pqdsa_public_blob(blob) == first.keys[0].public
    with pytest.raises(ValueError):
        signing.parse_ecc_public_blob(blob)


def test_windows_without_ml_dsa_signs_with_ecdsa_and_says_why():
    loaded = signing.WindowsKeyStore(FakeNcrypt(mldsa_supported=False)).load()
    assert [k.name for k in loaded.keys] == ["ECDSA P-256"]
    assert "ML-DSA-65: not supported by this Windows" in loaded.problems[0]
    signed = signing.sign_cbom(sample_cbom(), loaded.keys)
    assert [c.valid for c in signing.verify_cbom(signed)] == [True]
    assert signing.MLDSA_PUBLIC_PROPERTY not in json.dumps(signed)
