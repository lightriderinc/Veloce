"""Gate battery fixtures: starts a private Veloce agent on a temp socket."""
import json
import os
import shutil
import signal
import subprocess
import sys
import time

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, os.path.join(ROOT, "python"))

AGENT_BIN = os.environ.get("VELOCE_AGENT_BIN",
                           os.path.join(ROOT, "build", "bin", "veloce-agent"))
QSEARCH_BIN = os.environ.get("VELOCE_QSEARCH",
                             os.path.join(ROOT, "build", "bin", "qsearch"))
FIPS_DIR = os.path.join(ROOT, "build", "lib", "fips")
PQC_DIR = os.path.join(ROOT, "build", "lib", "pqc")


@pytest.fixture(autouse=True)
def _no_background_task(monkeypatch):
    """Saving a scan schedule registers an operating-system task (Windows
    Task Scheduler, systemd, launchd). Tests never do that on the machine
    running them; schedule tests that check the task use a fake runner."""
    monkeypatch.setenv("VELOCE_BACKGROUND_TASK", "0")
    # Nor create CBOM signing keys in the Windows key storage of the person
    # running them: signing tests use a fake key store.
    monkeypatch.setenv("VELOCE_CBOM_SIGNING", "0")
    # The fake TLS servers answer one ClientHello only; the full post-quantum
    # handshakes (OpenSSL 3.5) are tested in test_pqc_tls.py with real servers.
    monkeypatch.setenv("VELOCE_PQC_TLS", "0")


def _fips_lib():
    import glob
    libs = sorted(glob.glob(os.path.join(FIPS_DIR, "libwolfssl.so.*.*.*")))
    return libs[0] if libs else None


@pytest.fixture(scope="session")
def agent(tmp_path_factory):
    if not os.path.exists(AGENT_BIN):
        pytest.skip("agent not built (make -C agent)")
    lib = _fips_lib()
    if lib is None:
        pytest.skip("FIPS library not staged (scripts/build_fips.sh)")
    tmp = tmp_path_factory.mktemp("veloce")
    sock = str(tmp / "agent.sock")
    cfg = {
        "socket": sock,
        "fips_lib": lib,
        "fips_record": os.path.join(FIPS_DIR, "build-record.json"),
        "pqc_lib": os.path.join(PQC_DIR, "libveloce-pqc.so"),
        "pqc_record": os.path.join(PQC_DIR, "build-record.json"),
        "ems": {"mode": "disabled", "endpoint": "https://ems.lightriderinc.com",
                "policy": "fastest_available",
                "pubkey_hex": "cdec782a5dccf410739222245344883ca70d9a5788948f83a15cf94da3e355bf",
                "interval_s": 60, "bytes": 64, "entropy_mixin": "off"},
        # Hardware seed source by default; VELOCE_ENTROPY_SOURCE=os-drbg only
        # on hosts without RDSEED (reported as an unvalidated chain).
        "entropy": {"source": os.environ.get("VELOCE_ENTROPY_SOURCE",
                                             "rdseed")},
    }
    cfg_path = str(tmp / "agent.json")
    with open(cfg_path, "w") as f:
        json.dump(cfg, f)
    proc = subprocess.Popen([AGENT_BIN, "--config", cfg_path, "--quiet"],
                            stdout=subprocess.DEVNULL,
                            stderr=subprocess.DEVNULL)
    for _ in range(50):
        if os.path.exists(sock):
            break
        time.sleep(0.1)
    else:
        proc.kill()
        pytest.fail("agent did not create its socket")

    os.environ["VELOCE_SOCKET"] = sock
    import veloce
    veloce._client = None  # reset any cached client
    veloce.initialize(sock)
    yield {"proc": proc, "socket": sock, "config": cfg_path}
    proc.send_signal(signal.SIGTERM)
    try:
        proc.wait(timeout=5)
    except subprocess.TimeoutExpired:
        proc.kill()


@pytest.fixture(scope="session")
def veloce_sdk(agent):
    import veloce
    return veloce


@pytest.fixture()
def planted_tree(tmp_path):
    """Controlled sample environment with known crypto (spec 9, qSearch gate)."""
    (tmp_path / "legacy.c").write_text(
        '#include <openssl/ssl.h>\n'
        'RSA_generate_key(2048, 65537, 0, 0);\n'
        'ECDSA_sign(0, digest, 32, sig, &siglen, eckey);\n'
        'DH_generate_key(dh);\n')
    (tmp_path / "app.py").write_text(
        'from cryptography.hazmat.primitives.asymmetric import rsa\n'
        'key = rsa.generate_private_key(public_exponent=65537, '
        'key_size=2048)\n')
    (tmp_path / "modern.rs").write_text(
        '// uses ML-KEM via veloce agent\nlet kp = mlkem_generate_keypair();\n')
    cert = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-keyout",
         os.devnull, "-out", str(tmp_path / "server.pem"), "-days", "1",
         "-nodes", "-subj", "/CN=gate-test"],
        capture_output=True)
    if cert.returncode != 0:
        (tmp_path / "server.pem").write_text("")  # cert case then skipped
    return tmp_path


def cyclonedx_schema_errors(document):
    """Violations of the official CycloneDX 1.6 JSON schema (empty: valid)."""
    jsonschema = pytest.importorskip("jsonschema")
    schemas = os.path.join(ROOT, "tests", "schemas", "cyclonedx")

    def load(name):
        with open(os.path.join(schemas, name), encoding="utf-8") as handle:
            return json.load(handle)

    schema = load("bom-1.6.schema.json")
    store = {"http://cyclonedx.org/schema/" + name: load(name)
             for name in ("spdx.schema.json", "jsf-0.82.schema.json")}
    resolver = jsonschema.RefResolver(schema["$id"], schema, store=store)
    validator = jsonschema.Draft7Validator(
        schema, resolver=resolver, format_checker=jsonschema.FormatChecker())
    return [f"{'/'.join(map(str, e.absolute_path))}: {e.message[:120]}"
            for e in validator.iter_errors(document)]
