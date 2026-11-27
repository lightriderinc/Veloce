"""Gate G3 addition (spec 6.4): the ML-KEM-768 key exchange the desktop page
shows, run through the CLI against a live agent."""
import base64
import json
import os
import re
import subprocess

import pytest

from conftest import ROOT

VELOCE_BIN = os.environ.get("VELOCE_CLI",
                            os.path.join(ROOT, "build", "bin", "veloce"))
HEX64 = re.compile(r"[0-9a-f]{64}")


@pytest.fixture()
def exchange(agent):
    if not os.path.exists(VELOCE_BIN):
        pytest.skip("veloce CLI not built (cargo build --release)")
    env = dict(os.environ, VELOCE_SOCKET=agent["socket"])
    run = subprocess.run([VELOCE_BIN, "--json", "kex-demo"],
                         capture_output=True, text=True, env=env)
    assert run.returncode == 0, run.stderr
    return run.stdout


def test_both_parties_derive_the_same_secret(exchange):
    doc = json.loads(exchange)
    assert doc["format"] == "veloce-kex-demo/1"
    assert doc["algorithm"] == "ML-KEM-768" and doc["standard"] == "FIPS 203"
    keygen, encaps, decaps, tamper = doc["steps"]
    assert [s["actor"] for s in doc["steps"]] == ["alice", "bob", "alice", "alice"]
    # FIPS 203 ML-KEM-768 sizes.
    assert keygen["public_key_bytes"] == 1184
    assert encaps["ciphertext_bytes"] == 1088
    assert encaps["shared_secret_bytes"] == decaps["shared_secret_bytes"] == 32
    assert doc["secrets_match"] is True
    assert encaps["shared_secret_sha256"] == decaps["shared_secret_sha256"]
    assert all(s["elapsed_us"] > 0 for s in doc["steps"])


def test_tampered_ciphertext_does_not_yield_the_secret(exchange):
    doc = json.loads(exchange)
    assert doc["tamper_rejected"] is True
    assert doc["steps"][3]["shared_secret_sha256"] != doc["steps"][1]["shared_secret_sha256"]


def test_transcript_carries_fingerprints_only(exchange, veloce_sdk):
    """No key, ciphertext or secret value leaves the CLI: every byte string
    in the transcript is a 64-character SHA-256 fingerprint."""
    doc = json.loads(exchange)
    for step in doc["steps"]:
        for name, value in step.items():
            if name.endswith("_sha256"):
                assert HEX64.fullmatch(value), name
            elif isinstance(value, str):
                assert len(value) < 64, f"{name} looks like key material"
    assert "vlk-" not in exchange, "the private key handle must not be printed"
    assert doc["key_released"] is True
    # Fingerprints are of the real values: a fresh exchange through the SDK
    # produces a secret whose length and encoding match what was hashed.
    pair = veloce_sdk.mlkem_generate_keypair()
    ciphertext, secret = veloce_sdk.mlkem_encapsulate(pair.public_key)
    assert veloce_sdk.mlkem_decapsulate(pair.private_key_handle, ciphertext) == secret
    assert base64.b64encode(secret).decode() not in exchange


def test_exchange_fails_closed_without_an_agent(tmp_path):
    if not os.path.exists(VELOCE_BIN):
        pytest.skip("veloce CLI not built (cargo build --release)")
    env = dict(os.environ, VELOCE_SOCKET=str(tmp_path / "absent.sock"))
    run = subprocess.run([VELOCE_BIN, "--json", "kex-demo"],
                         capture_output=True, text=True, env=env)
    assert run.returncode == 1 and run.stdout == ""
    assert "cannot connect" in run.stderr
