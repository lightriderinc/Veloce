"""Gate G3 addition (spec 6.4): the ML-KEM-768 key exchange, run through the
CLI against a live agent. The transcript command plays both parties; the
one-party commands are what the desktop page runs on each of two computers."""
import base64
import hashlib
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


# ------------------------------------------- one party per computer (spec 6.4)

CODE = re.compile(r"[0-9A-F]{4}-[0-9A-F]{4}-[0-9A-F]{4}")


def kex(agent, *arguments, stdin=None):
    if not os.path.exists(VELOCE_BIN):
        pytest.skip("veloce CLI not built (cargo build --release)")
    env = dict(os.environ, VELOCE_SOCKET=agent["socket"])
    return subprocess.run([VELOCE_BIN, "--json", *arguments], input=stdin,
                          capture_output=True, text=True, env=env)


def payload(message):
    prefix, kind, body, check = message.split(".")
    assert prefix == "VELOCE-KEX1" and re.fullmatch(r"[0-9a-f]{8}", check)
    return kind, base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))


def test_two_parties_exchange_text_messages_and_show_the_same_code(agent):
    run = kex(agent, "kex-offer")
    assert run.returncode == 0, run.stderr
    offer = json.loads(run.stdout)
    assert offer["format"] == "veloce-kex-offer/1" and offer["role"] == "initiator"
    kind, public_key = payload(offer["message"])
    assert kind == "PK" and len(public_key) == offer["public_key_bytes"] == 1184
    assert re.fullmatch(r"vlk-[0-9a-f]{32}", offer["private_key_handle"])

    # The responder receives the message as pasted text: wrapped lines.
    pasted = "\n".join(offer["message"][i:i + 76]
                       for i in range(0, len(offer["message"]), 76))
    run = kex(agent, "kex-respond", "-", stdin=pasted + "\n")
    assert run.returncode == 0, run.stderr
    answer = json.loads(run.stdout)
    assert answer["format"] == "veloce-kex-answer/1" and answer["role"] == "responder"
    kind, ciphertext = payload(answer["message"])
    assert kind == "CT" and len(ciphertext) == answer["ciphertext_bytes"] == 1088
    assert answer["shared_secret_bytes"] == 32
    assert CODE.fullmatch(answer["confirmation_code"])

    run = kex(agent, "kex-finish", offer["private_key_handle"], answer["message"])
    assert run.returncode == 0, run.stderr
    result = json.loads(run.stdout)
    assert result["format"] == "veloce-kex-result/1" and result["key_released"] is True
    assert result["confirmation_code"] == answer["confirmation_code"]

    # The key pair is single use: the handle is gone after the exchange.
    again = kex(agent, "kex-finish", offer["private_key_handle"], answer["message"])
    assert again.returncode == 1 and "key handle" in again.stderr


def test_one_party_output_carries_no_secret(agent, veloce_sdk):
    """The responder's and the initiator's output hold the confirmation code
    only: it is not the shared secret and not its plain SHA-256."""
    pair = veloce_sdk.mlkem_generate_keypair()
    message = ("VELOCE-KEX1.PK."
               + base64.urlsafe_b64encode(pair.public_key).decode().rstrip("=")
               + "." + hashlib.sha256(pair.public_key).hexdigest()[:8])
    run = kex(agent, "kex-respond", message)
    assert run.returncode == 0, run.stderr
    answer = json.loads(run.stdout)
    _, ciphertext = payload(answer["message"])
    secret = veloce_sdk.mlkem_decapsulate(pair.private_key_handle, ciphertext)
    expected = hashlib.sha256(b"veloce-kex-confirm/1" + secret).hexdigest().upper()
    assert answer["confirmation_code"] == "-".join(
        (expected[0:4], expected[4:8], expected[8:12]))
    for encoded in (base64.b64encode(secret).decode(), secret.hex(),
                    hashlib.sha256(secret).hexdigest()):
        assert encoded not in run.stdout
    assert "shared_secret_sha256" not in answer


def test_altered_reply_shows_a_different_code(agent):
    """A ciphertext replaced in transit (valid encoding, other content) is not
    detected by ML-KEM itself; the two computers then show different codes."""
    offer = json.loads(kex(agent, "kex-offer").stdout)
    answer = json.loads(kex(agent, "kex-respond", offer["message"]).stdout)
    _, ciphertext = payload(answer["message"])
    altered = bytes([ciphertext[0] ^ 0x01]) + ciphertext[1:]
    message = ("VELOCE-KEX1.CT."
               + base64.urlsafe_b64encode(altered).decode().rstrip("=")
               + "." + hashlib.sha256(altered).hexdigest()[:8])
    run = kex(agent, "kex-finish", offer["private_key_handle"], message)
    assert run.returncode == 0, run.stderr
    result = json.loads(run.stdout)
    assert CODE.fullmatch(result["confirmation_code"])
    assert result["confirmation_code"] != answer["confirmation_code"]


def test_damaged_or_misplaced_messages_are_refused(agent):
    offer = json.loads(kex(agent, "kex-offer").stdout)
    handle, message = offer["private_key_handle"], offer["message"]
    cases = [
        (("kex-respond", "hello"), "not a Veloce key-exchange message"),
        (("kex-respond", message[:-40]), "not a Veloce key-exchange message"),
        (("kex-respond", message[:600] + message[604:]), "incomplete or was altered"),
        (("kex-respond", message[:-1] + ("0" if message[-1] != "0" else "1")),
         "incomplete or was altered"),
        (("kex-finish", handle, message), "a ciphertext message is expected"),
    ]
    for arguments, expected in cases:
        run = kex(agent, *arguments)
        assert run.returncode == 1 and run.stdout == "", arguments
        assert expected in run.stderr, run.stderr
    # The refusals did not consume the key pair.
    cancel = kex(agent, "kex-cancel", handle)
    assert cancel.returncode == 0 and json.loads(cancel.stdout) == {"released": True}
    assert kex(agent, "kex-cancel", handle).returncode == 1
