"""Desktop UI model and release-contract tests."""
import importlib.util
import hashlib
import json
from pathlib import Path
import struct
import subprocess
import sys

import pytest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT))

from desktop import veloce_desktop


def test_windows_folder_picker_uses_foreground_owner(monkeypatch, tmp_path):
    captured = {}

    def fake_run(command, **kwargs):
        captured["command"] = command
        return subprocess.CompletedProcess(command, 0, f"{tmp_path}\n", "")

    monkeypatch.setattr(veloce_desktop.platform, "system", lambda: "Windows")
    monkeypatch.setattr(veloce_desktop.subprocess, "run", fake_run)

    selected = veloce_desktop.DesktopService("token").select_directory()

    script = captured["command"][-1]
    assert selected == str(tmp_path.resolve())
    assert "$owner.TopMost=$true" in script
    assert "$owner.Activate()" in script
    assert "$d.ShowDialog($owner)" in script


def _load_release_builder():
    path = ROOT / "scripts" / "build_desktop_release.py"
    spec = importlib.util.spec_from_file_location("build_desktop_release", path)
    assert spec and spec.loader
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def test_summarize_findings_for_dashboard():
    report = {
        "scan_root": "/project",
        "files_scanned": 12,
        "findings": [
            {"algorithm": "RSA", "classification": "quantum-vulnerable",
             "risk": "high", "asset": "a.py", "source_of_evidence": "a.py:1"},
            {"algorithm": "RSA", "classification": "quantum-vulnerable",
             "risk": "medium", "asset": "b.py", "source_of_evidence": "b.py:2"},
            {"algorithm": "ML-KEM", "classification": "pqc-ready",
             "risk": "info", "asset": "c.py", "source_of_evidence": "c.py:3"},
        ],
    }
    summary = veloce_desktop.summarize_findings(report)
    assert summary["files_scanned"] == 12
    assert summary["counts"] == {
        "total": 3,
        "quantum_vulnerable": 2,
        "high_risk": 1,
        "pqc_ready": 1,
    }
    assert summary["top_algorithms"][0] == {"algorithm": "RSA", "count": 2}


def test_fips_snapshot_never_infers_live_approval(monkeypatch):
    monkeypatch.setattr(veloce_desktop, "find_tool", lambda *_: None)
    monkeypatch.setattr(
        veloce_desktop,
        "load_record",
        lambda name: {"fips_certificate": "#4718", "sha256": "abc"}
        if name.startswith("wolfcrypt") else {"pqc_inside_fips_boundary": False},
    )
    snapshot = veloce_desktop.DesktopService("token").fips_snapshot()
    assert snapshot["live"] is False
    assert snapshot["approved_mode"] is False
    assert snapshot["state"] == "unavailable"
    assert snapshot["fips_record"]["fips_certificate"] == "#4718"


def test_entropy_snapshot_merges_providers_and_mixin(monkeypatch):
    service = veloce_desktop.DesktopService("token")
    monkeypatch.setattr(veloce_desktop, "find_tool",
                        lambda *_: Path("/opt/veloce/bin/veloce"))

    def fake_command(command, timeout=20):
        if command[-1] == "entropy":
            return {"providers": [
                {"name": "lightrider-local", "health": "ok",
                 "seed_blocks_verified": 3, "seed_health_failures": 0},
                {"name": "cloud-entropy-mixin", "state": "off",
                 "last_mixin": "never"},
            ]}
        return {"ems": {"mode": "disabled", "entropy_mixin": "off"},
                "entropy": {"healthy": True}}

    monkeypatch.setattr(veloce_desktop, "run_json_command", fake_command)
    snapshot = service.entropy_snapshot()
    assert snapshot["live"] is True
    assert snapshot["mixin"]["state"] == "off"
    local = [p for p in snapshot["providers"]
             if p["name"] == "lightrider-local"][0]
    assert local["seed_health_failures"] == 0


def test_entropy_snapshot_unavailable_without_cli(monkeypatch):
    monkeypatch.setattr(veloce_desktop, "find_tool", lambda *_: None)
    snapshot = veloce_desktop.DesktopService("token").entropy_snapshot()
    assert snapshot["live"] is False
    assert snapshot["mixin"]["state"] == "off"


def _pe_x86_64() -> bytes:
    value = bytearray(512)
    value[:2] = b"MZ"
    struct.pack_into("<I", value, 0x3C, 0x80)
    value[0x80:0x84] = b"PE\0\0"
    struct.pack_into("<H", value, 0x84, 0x8664)
    return bytes(value)


def _macho(arch: str) -> bytes:
    cpu_type = 0x01000007 if arch == "x86_64" else 0x0100000C
    return b"\xcf\xfa\xed\xfe" + struct.pack("<I", cpu_type) + bytes(504)


def _write_runtime(root: Path, environment: str, suffix: str,
                   target: str = "windows", arch: str = "x86_64") -> None:
    (root / "bin").mkdir(parents=True)
    (root / "lib").mkdir()
    native = _pe_x86_64() if target == "windows" else _macho(arch)
    agent = native + b"agent"
    fips = native + b"fips"
    pqc = native + b"pqc"
    (root / "bin" / f"veloce-agent{suffix}").write_bytes(agent)
    (root / "lib" / "wolfcrypt-native.bin").write_bytes(fips)
    (root / "lib" / "veloce-pqc-native.bin").write_bytes(pqc)
    (root / "lib" / "wolfcrypt-fips.build-record.json").write_text(json.dumps({
        "library": "wolfcrypt-native.bin",
        "sha256": hashlib.sha256(fips).hexdigest(),
        "operating_environment": environment,
    }))
    (root / "lib" / "veloce-pqc.build-record.json").write_text(json.dumps({
        "library": "veloce-pqc-native.bin",
        "sha256": hashlib.sha256(pqc).hexdigest(),
        "operating_environment": environment,
    }))


def test_windows_runtime_contract(tmp_path):
    builder = _load_release_builder()
    _write_runtime(tmp_path, "Windows 11 Pro x86_64", ".exe")
    builder.validate_runtime(tmp_path, "windows")


@pytest.mark.parametrize("arch", ["x86_64", "arm64"])
def test_macos_runtime_contract(tmp_path, arch):
    builder = _load_release_builder()
    _write_runtime(tmp_path, f"macOS 15 {arch}", "", "macos", arch)
    builder.validate_runtime(tmp_path, "macos", arch)


def test_runtime_contract_rejects_wrong_operating_environment(tmp_path):
    builder = _load_release_builder()
    _write_runtime(tmp_path, "Linux x86_64", ".exe")
    with pytest.raises(SystemExit, match="does not match"):
        builder.validate_runtime(tmp_path, "windows")


def test_runtime_contract_rejects_hash_mismatch(tmp_path):
    builder = _load_release_builder()
    _write_runtime(tmp_path, "Windows 11 Pro x86_64", ".exe")
    (tmp_path / "lib" / "wolfcrypt-native.bin").write_bytes(_pe_x86_64() + b"changed")
    with pytest.raises(SystemExit, match="SHA-256"):
        builder.validate_runtime(tmp_path, "windows")


def test_runtime_contract_rejects_wrong_native_architecture(tmp_path):
    builder = _load_release_builder()
    _write_runtime(tmp_path, "macOS 15 arm64", "", "macos", "x86_64")
    for record_name in ["wolfcrypt-fips.build-record.json",
                        "veloce-pqc.build-record.json"]:
        record_path = tmp_path / "lib" / record_name
        record = json.loads(record_path.read_text())
        record["operating_environment"] = "macOS 15 arm64"
        record_path.write_text(json.dumps(record))
    with pytest.raises(SystemExit, match="does not contain arm64"):
        builder.validate_runtime(tmp_path, "macos", "arm64")


def test_macos_full_runtime_exports_socket_before_cli(monkeypatch, tmp_path):
    monkeypatch.delenv("VELOCE_SOCKET", raising=False)
    monkeypatch.setattr(veloce_desktop.platform, "system", lambda: "Darwin")
    monkeypatch.setattr(veloce_desktop, "_user_state_dir", lambda *_: tmp_path)
    monkeypatch.setattr(veloce_desktop, "find_tool", lambda *_: tmp_path / "veloce")
    service = veloce_desktop.DesktopService("token")
    monkeypatch.setattr(service, "_release_manifest",
                        lambda: {"mode": "full-runtime"})

    observed = []
    def fake_command(command, timeout=20):
        observed.append((command[-1], veloce_desktop.os.environ.get("VELOCE_SOCKET")))
        if command[-1] == "status":
            return {"approved_mode": True, "state": "ok"}
        return {}

    monkeypatch.setattr(veloce_desktop, "run_json_command", fake_command)
    snapshot = service.fips_snapshot()
    assert snapshot["live"] is True
    assert observed[0] == ("status", str(tmp_path / "agent.sock"))


# ------------------------------------------- Lightrider API key (spec 4.9)

VALID_KEY = "lr_testkey_0123456789abcdef"


@pytest.fixture()
def desktop(monkeypatch, tmp_path):
    """A service with private state and report directories and no agent."""
    state = tmp_path / "state"
    monkeypatch.setattr(veloce_desktop, "_user_state_dir", lambda *_: state)
    monkeypatch.setenv("VELOCE_REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.delenv("VELOCE_EMS_ENDPOINT", raising=False)
    monkeypatch.delenv("VELOCE_EMS_CA_FILE", raising=False)
    # No test reaches the real Lightrider platform; tests that exercise the
    # platform path replace this stand-in.
    monkeypatch.setattr(
        veloce_desktop, "verify_platform_key",
        lambda *a, **k: ("invalid", "the Lightrider platform does not "
                                    "recognize this API key"))
    service = veloce_desktop.DesktopService("token")
    service.state_dir = state
    return service


PLATFORM_KEY = "lr_live_0123456789abcdefghijklmnop"


def _accept_only(valid_key):
    def verify(api_key, endpoint=None, timeout=10.0):
        if api_key == valid_key:
            return "valid", "accepted by the Lightrider EMS"
        return "invalid", "the Lightrider EMS does not recognize this API key"
    return verify


@pytest.fixture()
def mock_ems(tmp_path):
    """HTTPS server with the EMS answer contract: 200 for one key, else 401."""
    import http.server
    import ssl
    import threading

    cert, key = tmp_path / "ems.pem", tmp_path / "ems.key"
    made = subprocess.run(
        ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes",
         "-keyout", str(key), "-out", str(cert), "-days", "1",
         "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"],
        capture_output=True)
    if made.returncode != 0:
        pytest.skip("openssl unavailable; cannot create the mock EMS certificate")
    seen = []

    class Handler(http.server.BaseHTTPRequestHandler):
        def log_message(self, *args):
            pass

        def do_GET(self):
            # Platform contract: the source list answers 200 for a known
            # account key and 401 otherwise.
            seen.append((self.path, None))
            ok = self.headers.get("Authorization") == f"Bearer {PLATFORM_KEY}"
            payload = b'{"sources":[]}' if ok else b'{"error":"invalid_api_key"}'
            self.send_response(200 if ok else 401)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

        def do_POST(self):
            body = json.loads(self.rfile.read(
                int(self.headers.get("Content-Length", "0"))))
            seen.append((self.path, body))
            ok = self.headers.get("Authorization") == f"Bearer {VALID_KEY}"
            payload = (b'{"bytes_hex":"00","receipt":{}}' if ok else
                       b"unauthorized: invalid Light Rider API key")
            self.send_response(200 if ok else 401)
            self.send_header("Content-Length", str(len(payload)))
            self.end_headers()
            self.wfile.write(payload)

    server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Handler)
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(str(cert), str(key))
    server.socket = context.wrap_socket(server.socket, server_side=True)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    yield {"endpoint": f"https://127.0.0.1:{server.server_address[1]}",
           "ca_file": str(cert), "seen": seen}
    server.shutdown()
    server.server_close()


def test_api_key_check_follows_the_ems_answer(mock_ems, monkeypatch):
    monkeypatch.setenv("VELOCE_EMS_CA_FILE", mock_ems["ca_file"])
    endpoint = mock_ems["endpoint"]
    assert veloce_desktop.verify_api_key(VALID_KEY, endpoint)[0] == "valid"
    assert veloce_desktop.verify_api_key("lr_wrong_0000000000", endpoint)[0] == "invalid"
    path, body = mock_ems["seen"][0]
    assert path == "/v1/entropy/request"
    assert body["bytes"] == 1 and body["policy"] == "fastest_available"
    # Plain HTTP is refused before any request is made.
    plain = endpoint.replace("https://", "http://")
    assert veloce_desktop.verify_api_key(VALID_KEY, plain)[0] == "unreachable"
    assert len(mock_ems["seen"]) == 2


def test_api_key_check_pins_the_trust_anchor(mock_ems, monkeypatch):
    """Without the override the pinned ISRG root rejects any other issuer."""
    monkeypatch.delenv("VELOCE_EMS_CA_FILE", raising=False)
    verdict, detail = veloce_desktop.verify_api_key(VALID_KEY, mock_ems["endpoint"])
    assert verdict == "unreachable" and "unreachable" in detail
    assert mock_ems["seen"] == []


def test_api_key_check_reports_an_unreachable_service():
    verdict, _ = veloce_desktop.verify_api_key(VALID_KEY, "https://127.0.0.1:9")
    assert verdict == "unreachable"


def test_qsearch_is_locked_without_an_api_key(desktop, monkeypatch):
    calls = []
    monkeypatch.setattr(veloce_desktop, "verify_api_key",
                        lambda *a, **k: calls.append(a) or ("valid", ""))
    overview = desktop.qsearch_overview()
    assert overview["license"]["state"] == "missing"
    assert overview["license"]["qsearch_enabled"] is False
    assert overview["result"] is None and overview["watch_folders"] == []
    assert overview["discovery"]["state"] == "idle"
    with pytest.raises(RuntimeError, match="locked"):
        desktop.start_discovery("manual")
    assert calls == [], "no network request may be made without a stored key"


def test_activation_stores_only_an_accepted_key(desktop, monkeypatch):
    monkeypatch.setattr(veloce_desktop, "verify_api_key", _accept_only(VALID_KEY))
    monkeypatch.setattr(desktop, "maybe_auto_discover", lambda *_: None)
    license_file = desktop.state_dir / "license.json"

    with pytest.raises(ValueError, match="starts with lr_"):
        desktop.activate_license("not a key")
    with pytest.raises(ValueError, match="does not recognize"):
        desktop.activate_license("lr_wrong_0000000000")
    assert not license_file.exists()

    status = desktop.activate_license(f"  {VALID_KEY}\n")
    assert status["state"] == "active" and status["qsearch_enabled"] is True
    assert VALID_KEY not in json.dumps(status)
    assert status["key_hint"].startswith("lr_te") and "…" in status["key_hint"]
    assert json.loads(license_file.read_text())["api_key"] == VALID_KEY
    if veloce_desktop.os.name != "nt":
        assert license_file.stat().st_mode & 0o077 == 0

    assert desktop.remove_license()["state"] == "missing"
    assert not license_file.exists()


def test_activation_does_not_store_a_key_it_cannot_check(desktop, monkeypatch):
    monkeypatch.setattr(veloce_desktop, "verify_api_key",
                        lambda *a, **k: ("unreachable", "Lightrider EMS is unreachable"))
    with pytest.raises(RuntimeError, match="not stored"):
        desktop.activate_license(VALID_KEY)
    assert not (desktop.state_dir / "license.json").exists()


def _store_license(desktop, age_seconds, state="active"):
    stamp = int(veloce_desktop.time.time()) - age_seconds
    veloce_desktop._write_private_json(desktop.state_dir / "license.json", {
        "api_key": VALID_KEY, "state": state, "validated_unix": stamp,
        "checked_unix": stamp})


@pytest.mark.parametrize("age,state,enabled", [
    (60, "active", True),
    (veloce_desktop.LICENSE_RECHECK_SECONDS * 3, "grace", True),
    (veloce_desktop.LICENSE_GRACE_SECONDS + 60, "expired", False),
])
def test_offline_period_for_a_checked_key(desktop, age, state, enabled):
    _store_license(desktop, age)
    status = desktop.license_status()
    assert status["state"] == state and status["qsearch_enabled"] is enabled


def test_recheck_revokes_refused_key_and_keeps_key_when_offline(desktop, monkeypatch):
    _store_license(desktop, veloce_desktop.LICENSE_RECHECK_SECONDS * 2)
    monkeypatch.setattr(veloce_desktop, "verify_api_key",
                        lambda *a, **k: ("unreachable", "offline"))
    assert desktop.refresh_license()["state"] == "grace"
    # The failed attempt is not repeated until the retry interval passes.
    monkeypatch.setattr(veloce_desktop, "verify_api_key",
                        lambda *a, **k: pytest.fail("checked again too early"))
    assert desktop.refresh_license()["qsearch_enabled"] is True

    monkeypatch.setattr(veloce_desktop, "verify_api_key",
                        lambda *a, **k: ("invalid", "refused"))
    status = desktop.refresh_license(force=True)
    assert status["state"] == "invalid" and status["qsearch_enabled"] is False
    assert desktop.qsearch_overview()["result"] is None


def test_packaged_agent_receives_the_active_api_key(desktop):
    assert desktop._active_api_key() == ""
    _store_license(desktop, 60)
    assert desktop._active_api_key() == VALID_KEY
    _store_license(desktop, 60, state="invalid")
    assert desktop._active_api_key() == ""


# ------------------------------------- agent start at application launch

@pytest.fixture()
def packaged_runtime(desktop, monkeypatch, tmp_path):
    """A full-runtime package whose agent answers only after it was started."""
    lib = tmp_path / "lib"
    lib.mkdir()
    records = {}
    for name, library in (("wolfcrypt-fips.build-record.json", "fips.bin"),
                          ("veloce-pqc.build-record.json", "pqc.bin")):
        (lib / library).write_bytes(b"\0")
        records[name] = {"library": library, "_record_path": str(lib / name)}
    monkeypatch.setattr(veloce_desktop, "load_record", records.get)
    monkeypatch.setattr(veloce_desktop, "find_tool",
                        lambda name, _env: tmp_path / "bin" / name)
    monkeypatch.setattr(desktop, "_release_manifest",
                        lambda: {"mode": "full-runtime"})
    monkeypatch.setattr(veloce_desktop.time, "sleep", lambda _s: None)
    runtime = {"running": False, "started": []}

    def fake_popen(command, **_options):
        runtime["started"].append(command)
        runtime["running"] = True
        return type("Process", (), {"pid": 4242})()

    def fake_command(command, timeout=20):
        if not runtime["running"]:
            raise RuntimeError("veloce: cannot connect to the agent")
        return {"approved_mode": True, "state": "ok"}

    monkeypatch.setattr(veloce_desktop.subprocess, "Popen", fake_popen)
    monkeypatch.setattr(veloce_desktop, "run_json_command", fake_command)
    return runtime


def test_the_agent_starts_with_the_application(desktop, packaged_runtime, tmp_path):
    assert desktop.start_agent_at_launch() is True
    state = tmp_path / "state"
    assert packaged_runtime["started"] == [[
        str(tmp_path / "bin" / "veloce-agent"), "--config",
        str(state / "agent.json"), "--quiet"]]
    config = json.loads((state / "agent.json").read_text())
    assert config["ems"]["mode"] == "disabled"
    assert (state / "agent.pid").read_text() == "4242\n"
    # The dashboard reads the running agent; nothing is started twice.
    assert desktop.fips_snapshot()["live"] is True
    assert len(packaged_runtime["started"]) == 1


def test_launch_reuses_an_agent_that_already_answers(desktop, packaged_runtime):
    packaged_runtime["running"] = True
    assert desktop.start_agent_at_launch() is True
    assert packaged_runtime["started"] == []


def test_launch_reports_an_agent_that_never_answers(desktop, packaged_runtime,
                                                    monkeypatch):
    monkeypatch.setattr(
        veloce_desktop.subprocess, "Popen",
        lambda command, **_o: type("Process", (), {"pid": 7})())
    assert desktop.start_agent_at_launch(wait_s=0.05) is False
    assert desktop.fips_snapshot()["live"] is False


def test_launch_starts_nothing_in_a_discovery_only_package(desktop, monkeypatch):
    monkeypatch.setattr(desktop, "_release_manifest",
                        lambda: {"mode": "discovery-only"})
    monkeypatch.setattr(veloce_desktop, "run_json_command",
                        lambda *a, **k: pytest.fail("the CLI was started"))
    monkeypatch.setattr(veloce_desktop.subprocess, "Popen",
                        lambda *a, **k: pytest.fail("a program was started"))
    assert desktop.start_agent_at_launch() is False


def test_a_status_request_waits_for_the_launch_start(desktop, packaged_runtime):
    """The dashboard opens while the agent is still starting: its request
    waits for the launch start and then reads the live agent."""
    import threading
    desktop._bootstrap_attempted = True          # the launch start spawned it
    desktop._bootstrap_lock.acquire()
    answers = []
    request = threading.Thread(
        target=lambda: answers.append(desktop.fips_snapshot()["live"]))
    request.start()
    request.join(0.2)
    assert request.is_alive() and answers == []
    packaged_runtime["running"] = True
    desktop._bootstrap_lock.release()
    request.join(5)
    assert answers == [True]


# -------------------------------------- automatic discovery (spec 4.8)

QSEARCH_BIN = ROOT / "build" / "bin" / "qsearch"


def _wait_for_discovery(desktop, timeout=60.0):
    deadline = veloce_desktop.time.time() + timeout
    while veloce_desktop.time.time() < deadline:
        overview = desktop.qsearch_overview()
        if overview["discovery"]["state"] in ("complete", "failed"):
            return overview
        veloce_desktop.time.sleep(0.1)
    pytest.fail("automatic discovery did not finish")


def test_discovery_runs_automatically_and_fills_the_cbom_view(desktop, tmp_path):
    if not QSEARCH_BIN.exists():
        pytest.skip("qsearch not built (cargo build --release)")
    project = tmp_path / "project"
    project.mkdir()
    (project / "legacy.c").write_text(
        "RSA_generate_key(2048, 65537, 0, 0);\nECDH_compute_key(k);\n"
        "ECDSA_sign(0, d, 32, s, &n, k);\nMD5(x);\n")
    (project / "modern.rs").write_text("let kp = mlkem_generate_keypair();\n")
    _store_license(desktop, 60)
    desktop.set_watch_folder("add", str(project))  # starts a run, no click

    overview = _wait_for_discovery(desktop)
    assert overview["discovery"]["error"] is None
    assert overview["watch_folders"] == [str(project.resolve())]
    result = overview["result"]
    assert "host inventory" in result["scan_root"]
    assert str(project.resolve()) in result["scan_root"]

    assets = {a["name"]: a for a in result["assets"]}
    assert assets["RSA"]["priority"] == "P1" and "ML-KEM-768" in assets["RSA"]["target"]
    assert assets["ECDH"]["priority"] == "P1"
    assert assets["ECDSA"]["priority"] == "P2" and assets["ECDSA"]["target"] == "ML-DSA-65"
    assert assets["MD5"]["priority"] == "P3" and assets["MD5"]["target"] == "SHA-384"
    assert assets["ML-KEM"]["classification"] == "pqc-ready"
    assert assets["ML-KEM"]["target"] == ""
    assert result["assets"][0]["priority"] == "P1", "assets are ordered by priority"

    evaluation = result["evaluation"]
    counts = evaluation["counts"]
    assert evaluation["priorities"]["P1"] >= 2
    classified = counts["pqc_ready"] + counts["quantum_vulnerable"]
    assert evaluation["readiness_percent"] == int(
        100 * counts["pqc_ready"] / classified + 0.5)
    cbom = result["cbom"]
    assert (cbom["format"], cbom["spec_version"]) == ("CycloneDX", "1.6")
    assert cbom["components"] >= counts["assets"] > 0
    assert set(veloce_desktop.REPORT_FILES) <= set(result["outputs"])
    # tls-check.json only with endpoints; cbom.qsearch.cdx.json only with a qSearch before 1.4
    assert set(veloce_desktop.EXTRA_REPORT_FILES) - {"tls-check.json", "network-discovery.json",
                                                     "cbom.qsearch.cdx.json"} <= set(result["outputs"])
    report = Path(result["output"])
    assert report == desktop.latest_report_dir() and (report / "cbom.cdx.json").is_file()
    assert report.parent == desktop.report_root() and report.name.startswith("qsearch-")

    # A new launch shows the previous report at once. The schedule decides
    # whether a scan is due; a report made a moment ago is not rescanned.
    relaunched = veloce_desktop.DesktopService("token")
    first = relaunched.qsearch_overview()
    assert first["result"]["generated_unix"] == result["generated_unix"]
    assert first["discovery"]["state"] == "idle"
    assert first["schedule"]["next_due_unix"] == \
        result["generated_unix"] + 24 * 3600

    # Removing the key hides the results again.
    desktop.remove_license()
    assert desktop.qsearch_overview()["result"] is None


# ----------------------------------------------- scan schedule (spec 4.8)

@pytest.fixture()
def scheduled(desktop, monkeypatch):
    """An active key, a qSearch stand-in, and recorded scan starts."""
    _store_license(desktop, 60)
    monkeypatch.setattr(veloce_desktop, "find_tool",
                        lambda *_: Path("/opt/veloce/bin/qsearch"))
    monkeypatch.setattr(desktop, "_load_cached_result", lambda: None)
    starts = []
    monkeypatch.setattr(desktop, "start_discovery", starts.append)
    return starts


def test_the_default_schedule_is_daily(desktop):
    assert desktop.scan_schedule() == {
        "enabled": True, "every": 24, "unit": "hours", "interval_seconds": 86400}
    # A stored value that is not a valid schedule falls back to the default.
    veloce_desktop._write_private_json(desktop._settings_path(), {
        "scan_schedule": {"enabled": "yes", "every": 0, "unit": "years"}})
    assert desktop.scan_schedule()["interval_seconds"] == 86400


def test_the_client_sets_how_often_scans_run(desktop, scheduled):
    view = desktop.set_scan_schedule(True, 2, "weeks")
    assert view["interval_seconds"] == 14 * 86400
    stored = json.loads(desktop._settings_path().read_text())
    assert stored["scan_schedule"] == {"enabled": True, "every": 2, "unit": "weeks"}
    assert desktop.scan_schedule()["every"] == 2
    # The schedule survives a change of the watched folders, and the reverse.
    stored["watch_folders"] = ["/srv/project"]
    veloce_desktop._write_private_json(desktop._settings_path(), stored)
    desktop.set_scan_schedule(True, 30, "minutes")
    assert desktop.watch_folders() == ["/srv/project"]
    assert desktop.scan_schedule()["interval_seconds"] == 1800

    for enabled, every, unit, message in (
            ("on", 1, "hours", "true or false"),
            (True, 0, "hours", "whole number"),
            (True, 1.5, "hours", "whole number"),
            (True, True, "hours", "whole number"),
            (True, 1, "months", "minutes, hours, days, or weeks"),
            (True, 14, "minutes", "between 15 minutes and 366 days"),
            (True, 53, "weeks", "between 15 minutes and 366 days")):
        with pytest.raises(ValueError, match=message):
            desktop.set_scan_schedule(enabled, every, unit)
    assert desktop.scan_schedule()["interval_seconds"] == 1800


def test_a_scan_runs_only_when_the_schedule_says_it_is_due(desktop, scheduled):
    now = veloce_desktop.time.time()
    desktop.set_scan_schedule(True, 6, "hours")
    scheduled.clear()

    desktop.maybe_auto_discover()                 # no report yet
    assert scheduled == ["first"]
    desktop.discovery["completed_at"] = now - 5 * 3600
    desktop.maybe_auto_discover()                 # five of six hours passed
    assert scheduled == ["first"]
    assert desktop.qsearch_overview()["schedule"]["next_due_unix"] == \
        int(now - 5 * 3600 + 6 * 3600)
    desktop.discovery["completed_at"] = now - 6 * 3600 - 1
    desktop.maybe_auto_discover()                 # due
    assert scheduled == ["first", "schedule"]

    # A shorter interval makes the scan due as soon as it is saved.
    desktop.discovery["completed_at"] = now - 3600
    desktop.maybe_auto_discover()
    assert len(scheduled) == 2
    desktop.set_scan_schedule(True, 30, "minutes")
    assert scheduled[-1] == "schedule" and len(scheduled) == 3


def test_automatic_scans_can_be_turned_off(desktop, scheduled):
    desktop.set_scan_schedule(False, 1, "hours")
    desktop.discovery["completed_at"] = veloce_desktop.time.time() - 30 * 86400
    scheduled.clear()
    desktop.maybe_auto_discover()
    assert scheduled == []
    assert desktop.qsearch_overview()["schedule"]["next_due_unix"] == 0
    # Actions of the client still scan: a new folder, a new key.
    desktop.maybe_auto_discover("folders")
    desktop.maybe_auto_discover("activation")
    assert scheduled == ["folders", "activation"]


def test_no_scheduled_scan_without_an_active_key(desktop, monkeypatch):
    monkeypatch.setattr(veloce_desktop, "find_tool",
                        lambda *_: Path("/opt/veloce/bin/qsearch"))
    monkeypatch.setattr(desktop, "start_discovery",
                        lambda *_: pytest.fail("a scan started without a key"))
    desktop.maybe_auto_discover()
    desktop.maybe_auto_discover("folders")


def test_the_scheduler_runs_without_the_page(desktop, scheduled, monkeypatch):
    """Scans follow the schedule while the process runs; no page request is
    needed. Stopping the application stops the scheduler."""
    monkeypatch.setattr(veloce_desktop, "SCHEDULER_TICK_SECONDS", 0.01)
    monkeypatch.setattr(desktop, "_refresh_license_async", lambda: None)
    desktop.discovery["completed_at"] = veloce_desktop.time.time() - 2 * 86400
    desktop.start_scheduler()
    desktop.start_scheduler()                     # one scheduler, not two
    deadline = veloce_desktop.time.time() + 5
    while not scheduled and veloce_desktop.time.time() < deadline:
        veloce_desktop.time.sleep(0.01)
    assert scheduled and scheduled[0] == "schedule"
    worker = desktop._scheduler
    desktop.request_shutdown()
    worker.join(5)
    assert not worker.is_alive()


def test_the_schedule_endpoint_validates_and_stores(desktop, scheduled):
    import http.client
    import threading
    server = veloce_desktop.ThreadingHTTPServer(
        ("127.0.0.1", 0), veloce_desktop.DesktopHandler)
    setattr(server, "service", desktop)
    threading.Thread(target=server.serve_forever, daemon=True).start()
    try:
        def post(body):
            connection = http.client.HTTPConnection(
                "127.0.0.1", server.server_address[1], timeout=10)
            connection.request(
                "POST", "/api/qsearch/schedule", json.dumps(body),
                {"Content-Type": "application/json",
                 "X-Veloce-Token": "token"})
            response = connection.getresponse()
            return response.status, json.loads(response.read())

        status, view = post({"enabled": True, "every": 3, "unit": "days"})
        assert status == 200 and view["interval_seconds"] == 3 * 86400
        status, error = post({"enabled": True, "every": 5, "unit": "minutes"})
        assert status != 200 and "15 minutes" in error["error"]
        assert desktop.scan_schedule()["every"] == 3
    finally:
        server.shutdown()
        server.server_close()


def test_discovery_never_replaces_a_directory_it_did_not_write(desktop):
    """Every run gets its own dated folder; folders it did not write (the
    pre-1.3.1 "automatic" folder, the user's own files) are left alone."""
    if not QSEARCH_BIN.exists():
        pytest.skip("qsearch not built (cargo build --release)")
    foreign = desktop.automatic_report_dir()
    foreign.mkdir(parents=True)
    (foreign / "keep.txt").write_text("user data")
    _store_license(desktop, 60)
    desktop.start_discovery("manual")
    overview = _wait_for_discovery(desktop)
    assert overview["discovery"]["state"] == "complete"
    assert (foreign / "keep.txt").read_text() == "user data"
    names = sorted(p.name for p in foreign.parent.iterdir())
    assert names[0] == "automatic" and names[1].startswith("qsearch-") and len(names) == 2


def test_watch_folder_rules(desktop, tmp_path, monkeypatch):
    monkeypatch.setattr(desktop, "maybe_auto_discover", lambda *_: None)
    with pytest.raises(ValueError, match="existing folder"):
        desktop.set_watch_folder("add", str(tmp_path / "missing"))
    folder = tmp_path / "src"
    folder.mkdir()
    assert desktop.set_watch_folder("add", str(folder)) == [str(folder.resolve())]
    assert desktop.set_watch_folder("add", str(folder)) == [str(folder.resolve())]
    assert desktop.set_watch_folder("remove", str(folder.resolve())) == []


# ------------------------------------------------ key exchange (spec 6.4)

KEX_PK = "VELOCE-KEX1.PK." + "A" * 1579 + ".0123abcd"
KEX_CT = "VELOCE-KEX1.CT." + "B" * 1451 + ".89ef4567"
KEX_HANDLE = "vlk-" + "0f" * 16


def test_key_exchange_needs_the_runtime(desktop, monkeypatch):
    monkeypatch.setattr(veloce_desktop, "find_tool", lambda *_: None)
    monkeypatch.setattr(desktop, "_release_manifest",
                        lambda: {"mode": "discovery-only"})
    assert desktop.kex_state() == {"available": False, "offer": None}
    with pytest.raises(RuntimeError, match="discovery-only"):
        desktop.kex_offer()


@pytest.fixture()
def kex_cli(desktop, monkeypatch):
    """A recorded stand-in for the CLI's one-party key-exchange commands."""
    calls = []

    def fake_command(command, timeout=20):
        calls.append(command[2:])
        name = command[2]
        if name == "kex-offer":
            return {"format": "veloce-kex-offer/1", "algorithm": "ML-KEM-768",
                    "standard": "FIPS 203", "role": "initiator",
                    "elapsed_us": 90, "public_key_bytes": 1184,
                    "public_key_sha256": "ab" * 32, "message": KEX_PK,
                    "private_key_handle": KEX_HANDLE}
        if name == "kex-respond":
            return {"format": "veloce-kex-answer/1", "role": "responder",
                    "elapsed_us": 70, "ciphertext_bytes": 1088,
                    "ciphertext_sha256": "cd" * 32, "shared_secret_bytes": 32,
                    "confirmation_code": "4F2A-91C3-77B0", "message": KEX_CT}
        if name == "kex-finish":
            return {"format": "veloce-kex-result/1", "role": "initiator",
                    "elapsed_us": 80, "shared_secret_bytes": 32,
                    "confirmation_code": "4F2A-91C3-77B0", "key_released": True}
        return {"released": True}

    monkeypatch.setattr(veloce_desktop, "find_tool",
                        lambda *_: Path("/opt/veloce/bin/veloce"))
    monkeypatch.setattr(veloce_desktop, "run_json_command", fake_command)
    return calls


def test_initiator_keeps_the_key_handle_and_finishes_with_the_reply(desktop, kex_cli):
    offer = desktop.kex_offer()
    assert offer["message"] == KEX_PK and offer["public_key_bytes"] == 1184
    # The handle stays in the desktop process: not in the reply, not in state.
    assert KEX_HANDLE not in json.dumps(offer)
    state = desktop.kex_state()
    assert state["available"] is True and state["offer"] == offer
    assert KEX_HANDLE not in json.dumps(state)

    # A pasted message may carry line breaks and spaces.
    wrapped = "\n".join(KEX_CT[i:i + 64] for i in range(0, len(KEX_CT), 64))
    result = desktop.kex_finish(f"  {wrapped}\n")
    assert result["confirmation_code"] == "4F2A-91C3-77B0"
    assert kex_cli[-1] == ["kex-finish", KEX_HANDLE, KEX_CT]
    assert desktop.kex_state()["offer"] is None


def test_responder_needs_only_the_public_key_message(desktop, kex_cli):
    answer = desktop.kex_respond(KEX_PK)
    assert answer["message"] == KEX_CT
    assert answer["confirmation_code"] == "4F2A-91C3-77B0"
    assert kex_cli == [["kex-respond", KEX_PK]]


def test_key_exchange_refuses_text_that_is_not_the_expected_message(desktop, kex_cli):
    for text in ("", "-", "--json", "hello", KEX_PK[:-1], KEX_PK + " extra"):
        with pytest.raises(ValueError, match="not a Veloce key-exchange message"):
            desktop.kex_respond(text)
    with pytest.raises(ValueError, match="public-key message is expected"):
        desktop.kex_respond(KEX_CT)
    with pytest.raises(ValueError, match="Create a key pair"):
        desktop.kex_finish(KEX_CT)
    desktop.kex_offer()
    with pytest.raises(ValueError, match="ciphertext message is expected"):
        desktop.kex_finish(KEX_PK)
    # Nothing reached the CLI except the offer.
    assert kex_cli == [["kex-offer"]]


def test_a_new_key_pair_and_shutdown_release_the_pending_one(desktop, kex_cli):
    desktop.kex_offer()
    desktop.kex_offer()
    assert kex_cli == [["kex-offer"], ["kex-cancel", KEX_HANDLE], ["kex-offer"]]
    desktop.request_shutdown()
    assert kex_cli[-1] == ["kex-cancel", KEX_HANDLE]
    assert desktop.kex_state()["offer"] is None


def test_cli_refusals_and_a_lost_key_are_input_errors(desktop, kex_cli, monkeypatch):
    desktop.kex_offer()

    def refuse(command, timeout=20):
        raise RuntimeError("veloce kex: the message is incomplete or was "
                           "altered; copy it again")

    monkeypatch.setattr(veloce_desktop, "run_json_command", refuse)
    with pytest.raises(ValueError, match="The message is incomplete"):
        desktop.kex_finish(KEX_CT)
    assert desktop.kex_state()["offer"] is not None, "the key pair stays usable"

    def lost(command, timeout=20):
        raise RuntimeError("veloce kex: mlkem_decapsulate failed: "
                           "unknown ML-KEM key handle")

    monkeypatch.setattr(veloce_desktop, "run_json_command", lost)
    with pytest.raises(ValueError, match="no longer holds this key pair"):
        desktop.kex_finish(KEX_CT)
    assert desktop.kex_state()["offer"] is None


# ------------------------------------------------ application window

def test_windows_opens_an_application_window_with_edge(tmp_path, monkeypatch):
    edge = tmp_path / "Microsoft" / "Edge" / "Application" / "msedge.exe"
    edge.parent.mkdir(parents=True)
    edge.write_bytes(b"")
    for name in ("ProgramFiles(x86)", "ProgramFiles", "LocalAppData"):
        monkeypatch.delenv(name, raising=False)
    monkeypatch.setenv("ProgramFiles", str(tmp_path))
    url = "http://127.0.0.1:5000/?token=t"
    command = veloce_desktop.app_window_command(url, "Windows")
    assert command[0] == str(edge) and f"--app={url}" in command


def test_interface_falls_back_to_the_default_browser(monkeypatch):
    opened = []
    monkeypatch.setattr(veloce_desktop, "app_window_command", lambda url: None)
    monkeypatch.setattr(veloce_desktop.webbrowser, "open", opened.append)
    assert veloce_desktop.open_interface("http://127.0.0.1:1/?token=t") == "browser"
    assert opened == ["http://127.0.0.1:1/?token=t"]

    # A window command that cannot start also falls back.
    monkeypatch.setattr(veloce_desktop, "app_window_command",
                        lambda url: ["/nonexistent/veloce-test-browser", url])
    assert veloce_desktop.open_interface("http://127.0.0.1:1/?token=t") == "browser"

    # --browser-tab: the window is not attempted.
    monkeypatch.setattr(veloce_desktop, "app_window_command",
                        lambda url: pytest.fail("window must not be tried"))
    assert veloce_desktop.open_interface("u", use_window=False) == "browser"


# ------------------------------------------------ Lightrider platform keys

def test_platform_key_check_is_a_source_list_request(mock_ems, monkeypatch):
    monkeypatch.setenv("VELOCE_PLATFORM_CA_FILE", mock_ems["ca_file"])
    endpoint = mock_ems["endpoint"]
    assert veloce_desktop.verify_platform_key(PLATFORM_KEY, endpoint)[0] == "valid"
    assert veloce_desktop.verify_platform_key("lr_live_wrong", endpoint)[0] == "invalid"
    # One GET each: no entropy is drawn and nothing is charged.
    assert mock_ems["seen"] == [("/api/v1/sources", None)] * 2
    plain = endpoint.replace("https://", "http://")
    assert veloce_desktop.verify_platform_key(PLATFORM_KEY, plain)[0] == "unreachable"
    assert veloce_desktop.verify_platform_key(
        PLATFORM_KEY, "https://127.0.0.1:9")[0] == "unreachable"


def test_a_platform_key_enables_qsearch_and_is_not_given_to_the_agent(desktop, monkeypatch):
    asked = []
    monkeypatch.setattr(veloce_desktop, "verify_api_key",
                        lambda key, *a, **k: asked.append(("ems", key)) or ("invalid", "no"))
    monkeypatch.setattr(veloce_desktop, "verify_platform_key",
                        lambda key, *a, **k: asked.append(("platform", key))
                        or ("valid", "accepted by the Lightrider platform"))
    monkeypatch.setattr(desktop, "maybe_auto_discover", lambda *_: None)
    status = desktop.activate_license(PLATFORM_KEY)
    assert status["state"] == "active" and status["qsearch_enabled"] is True
    # A key with the platform prefix is never sent to the EMS.
    assert asked == [("platform", PLATFORM_KEY)]
    record = json.loads(desktop._license_path().read_text(encoding="utf-8"))
    assert record["service"] == "platform"
    assert record["endpoint"] == veloce_desktop.PLATFORM_ENDPOINT
    # The EMS does not know platform keys: the agent's cloud entropy client
    # must not be configured with one.
    assert desktop._active_api_key() == ""
    # The periodic re-check asks the same service again.
    desktop.refresh_license(force=True)
    assert asked == [("platform", PLATFORM_KEY)] * 2


def test_key_routing_between_the_ems_and_the_platform(monkeypatch):
    answers = {}
    monkeypatch.setattr(veloce_desktop, "verify_api_key",
                        lambda key, *a, **k: answers["ems"])
    monkeypatch.setattr(veloce_desktop, "verify_platform_key",
                        lambda key, *a, **k: answers["platform"])
    check = veloce_desktop.verify_lightrider_key
    answers.update(ems=("valid", "e"), platform=("valid", "p"))
    assert check(VALID_KEY) == ("valid", "e", "ems")
    assert check(PLATFORM_KEY) == ("valid", "p", "platform")
    # An account key without the usual prefix: the EMS refuses, the platform accepts.
    answers.update(ems=("invalid", "e"), platform=("valid", "p"))
    assert check("lr_other_format_key_000000") == ("valid", "p", "platform")
    # Neither knows the key, or the platform cannot be asked: the EMS verdict stands.
    for platform_answer in (("invalid", "p"), ("unreachable", "p")):
        answers.update(ems=("invalid", "e"), platform=platform_answer)
        assert check("lr_other_format_key_000000") == ("invalid", "e", "ems")
    # An unreachable EMS is not papered over by asking the platform.
    answers.update(ems=("unreachable", "e"), platform=("valid", "p"))
    assert check(VALID_KEY) == ("unreachable", "e", "ems")
    # A re-check stays with the service that accepted the key.
    answers.update(ems=("invalid", "e"), platform=("valid", "p"))
    assert check(VALID_KEY, "ems") == ("invalid", "e", "ems")
    assert check(VALID_KEY, "platform") == ("valid", "p", "platform")


# ------------------------------------------------ blocked helper programs

def _blocked(*args, **kwargs):
    error = OSError("An Application Control policy has blocked this file")
    error.winerror = 4551
    raise error


def test_a_helper_blocked_by_windows_policy_is_reported_in_plain_words(monkeypatch):
    monkeypatch.setattr(veloce_desktop.subprocess, "run", _blocked)
    with pytest.raises(RuntimeError) as raised:
        veloce_desktop.run_json_command([r"C:\Veloce\bin\qsearch.exe", "auto"])
    text = str(raised.value)
    assert "Windows blocked qsearch.exe" in text
    assert "application control policy" in text and "WinError" not in text
    # Any other launch failure keeps its cause.
    monkeypatch.setattr(veloce_desktop.subprocess, "run",
                        lambda *a, **k: (_ for _ in ()).throw(FileNotFoundError("gone")))
    with pytest.raises(RuntimeError, match="Cannot start veloce: gone"):
        veloce_desktop.run_json_command(["/opt/veloce/bin/veloce", "status"])


def test_a_blocked_scanner_fails_the_run_with_that_message(desktop, monkeypatch, tmp_path):
    monkeypatch.setattr(veloce_desktop.subprocess, "run", _blocked)
    monkeypatch.setattr(veloce_desktop.subprocess, "Popen", _blocked)
    monkeypatch.setattr(desktop, "_agent_cbom_file", lambda *_: None)
    desktop._run_discovery(tmp_path / "qsearch.exe")
    assert desktop.discovery["state"] == "failed"
    assert "Windows blocked qsearch.exe" in desktop.discovery["error"]


def test_a_discovery_only_package_never_starts_the_cli(desktop, monkeypatch):
    """No agent exists in a discovery-only package, so nothing is launched to
    ask for one: the dashboard, cloud entropy and key exchange stay quiet."""
    monkeypatch.setattr(veloce_desktop, "find_tool",
                        lambda *_: Path("/opt/veloce/bin/veloce"))
    monkeypatch.setattr(desktop, "_release_manifest",
                        lambda: {"mode": "discovery-only"})
    monkeypatch.setattr(veloce_desktop, "run_json_command",
                        lambda *a, **k: pytest.fail("the CLI was started"))
    monkeypatch.setattr(veloce_desktop.subprocess, "run",
                        lambda *a, **k: pytest.fail("a program was started"))
    snapshot = desktop.fips_snapshot()
    assert snapshot["live"] is False and "discovery-only" in snapshot["message"]
    assert desktop.entropy_snapshot()["live"] is False
    assert desktop.kex_state() == {"available": False, "offer": None}
    assert desktop._agent_cbom_file(Path("/tmp")) is None
    with pytest.raises(RuntimeError, match="discovery-only"):
        desktop.kex_offer()
