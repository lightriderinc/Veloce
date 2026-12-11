"""Veloce Desktop -> Light Rider PQC platform Dashboard (Migrate destination)."""
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).parent))

import connect_mocks as mocks  # noqa: E402
from connect_helpers import finding, write_report  # noqa: E402
from desktop import veloce_desktop  # noqa: E402
from desktop.veloce_connect.http import HttpClient  # noqa: E402
from desktop.veloce_connect.model import load_run  # noqa: E402
from desktop.veloce_connect.sinks.lightrider import UPLOAD_FORMAT, LightriderPlatformSink  # noqa: E402

KEY = "lr_live_" + "a" * 48


def _run(tmp_path):
    rows = [finding("C:\\app\\tls.c", "RSA-2048", line=3),
            finding("C:\\app\\pq.c", "ML-KEM-768", cls="pqc-ready", risk="info", line=9)]
    mention = dict(finding("C:\\app\\notes.c", "RSA", cls="context", risk="info", line=1),
                   confidence="low", provenance="mentioned in a comment")
    return load_run(write_report(tmp_path / "r", rows + [mention]), host="LAPTOP-1")


def test_scan_reaches_the_platform_gzip_with_the_users_key(tmp_path):
    run = _run(tmp_path)
    server, state = mocks.pqc()
    with server:
        sink = LightriderPlatformSink(KEY, server.url, client_name="Veloce Desktop 1.4.0",
                                      client=HttpClient(max_attempts=1))
        assert sink.test().ok
        result = sink.push(run)
    assert result.ok and result.records == 3, result.detail
    assert result.files == ["https://pqc.example/dashboard/abc"]
    assert state["encoding"] == "gzip"
    key, body = state["uploads"][0]
    assert key == KEY and body["format"] == UPLOAD_FORMAT and body["source"] == "veloce-desktop"
    assert body["host"] == "LAPTOP-1" and body["client"] == "Veloce Desktop 1.4.0"
    assert body["scanned_at"].endswith("Z") and body["files_scanned"] == 10
    # qSearch's own field names, as the online qSearch reads findings.json.
    first = body["findings"][0]
    assert set(first) == {"algorithm", "classification", "risk", "asset", "source_of_evidence", "detail",
                          "cryptographic_service", "provenance", "confidence"}
    # The mention is sent too, marked low confidence (listed, not counted).
    assert [f["confidence"] for f in body["findings"]].count("low") == 1


def test_wrong_or_wrong_kind_of_key(tmp_path):
    run = _run(tmp_path)
    server, _ = mocks.pqc()
    with server:
        bad = LightriderPlatformSink("lr_live_" + "c" * 48, server.url, client=HttpClient(max_attempts=1))
        assert not bad.test().ok
        result = bad.push(run)
    assert not result.ok and "not valid" in result.detail
    with pytest.raises(ValueError, match="Light Rider Cloud API key"):
        LightriderPlatformSink("lr_b5abcdefghijkl", "https://pqc.example")   # an EMS key
    with pytest.raises(ValueError, match="Activate"):
        LightriderPlatformSink("", "https://pqc.example")


def test_destination_uses_the_activated_cloud_key(tmp_path, monkeypatch):
    monkeypatch.setattr(veloce_desktop, "_user_state_dir", lambda: tmp_path / "state")
    desktop = veloce_desktop.DesktopService("token")
    desktop.state_dir = tmp_path / "state"
    desktop.state_dir.mkdir()
    state = desktop.integrations_state()["targets"]["lightrider"]
    assert state["settings"] == {"url": "https://pqc.lightriderinc.com", "auto": False}
    assert not state["configured"]                    # no key yet; off by default
    stamp = int(veloce_desktop.time.time())
    veloce_desktop._write_private_json(desktop._license_path(), {
        "api_key": KEY, "service": "platform", "state": "active", "validated_unix": stamp, "checked_unix": stamp})
    assert desktop._platform_api_key() == KEY
    assert desktop.integrations_state()["targets"]["lightrider"]["configured"]
    # A test key for a local or dev platform, without activating it.
    monkeypatch.setenv("VELOCE_LIGHTRIDER_API_KEY", "lr_test_" + "d" * 48)
    assert desktop._platform_api_key() == "lr_test_" + "d" * 48
    with pytest.raises(ValueError, match="https://"):
        desktop.save_integration("lightrider", {"url": "ftp://x"})
