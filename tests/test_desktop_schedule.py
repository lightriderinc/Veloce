"""qSearch page, Phase 1: scan schedule (also while the app is closed), dated
reports with history and "What changed", the CycloneDX 1.6 CBOM in every
report, and Migrate (Splunk, Sentinel, SonarQube, CBOM file).

The end-to-end tests run the real qsearch binary: build/bin/qsearch after
cargo build --release, or the one VELOCE_QSEARCH names. Without it they are
skipped."""
import json
import os
import shutil
import sys
import threading
import urllib.request
import xml.etree.ElementTree as ET
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).parent))

import connect_mocks as mocks  # noqa: E402
from desktop import veloce_desktop  # noqa: E402
from desktop.veloce_connect import ostask  # noqa: E402
from desktop.veloce_connect.cbom import validate  # noqa: E402

# The built scanner, or an installed one: on Windows set VELOCE_QSEARCH to
# C:\Program Files\Veloce\_internal\bin\qsearch.exe to run these tests.
QSEARCH_BIN = Path(os.environ.get("VELOCE_QSEARCH") or
                   ROOT / "build" / "bin" / ("qsearch.exe" if os.name == "nt" else "qsearch"))
DEMO = ROOT / "integrations" / "demo"
VALID_KEY = "lr_testkey_0123456789abcdef"
needs_qsearch = pytest.mark.skipif(not QSEARCH_BIN.is_file(), reason="qsearch not built or VELOCE_QSEARCH not set")


class FakeScheduler:
    """Records what would be sent to Task Scheduler / systemctl / launchctl."""

    def __init__(self, fail=False, registered=True):
        self.calls = []
        self.fail = fail
        self.registered = registered

    def __call__(self, cmd):
        self.calls.append(cmd)
        if self.fail and cmd[:2] == ["schtasks", "/Create"]:
            return 1, "ERROR: Access is denied."
        if cmd[:2] == ["schtasks", "/Query"] and not self.registered:
            return 1, "ERROR: The system cannot find the file specified."
        return 0, "SUCCESS"


@pytest.fixture()
def desktop(monkeypatch, tmp_path):
    state = tmp_path / "state"
    monkeypatch.setattr(veloce_desktop, "_user_state_dir", lambda *_: state)
    monkeypatch.setenv("VELOCE_REPORT_DIR", str(tmp_path / "reports"))
    monkeypatch.setenv("VELOCE_QSEARCH", str(QSEARCH_BIN))
    monkeypatch.setattr(veloce_desktop, "verify_platform_key", lambda *a, **k: ("invalid", "no"))
    monkeypatch.setattr(veloce_desktop, "verify_api_key", lambda *a, **k: ("valid", "ok"))
    monkeypatch.setattr(veloce_desktop.platform, "system", lambda: "Windows")
    monkeypatch.setenv("VELOCE_BACKGROUND_TASK", "1")    # with the fake runner below
    service = veloce_desktop.DesktopService("token")
    service.state_dir = state
    service.os_runner = FakeScheduler()
    service._agent_cbom_file = lambda *_: None
    return service


def _activate(desktop, age=60):
    stamp = int(veloce_desktop.time.time()) - age
    veloce_desktop._write_private_json(desktop.state_dir / "license.json", {
        "api_key": VALID_KEY, "state": "active", "validated_unix": stamp, "checked_unix": stamp})


def _scan(desktop, trigger="manual"):
    desktop._run_discovery(QSEARCH_BIN, trigger)
    assert desktop.discovery["state"] == "complete", desktop.discovery["error"]
    return desktop.discovery_result


@pytest.fixture()
def project(tmp_path):
    target = tmp_path / "veloce-demo"
    shutil.copytree(DEMO / "project", target)
    return target


# ------------------------------------------------------------ reports

@needs_qsearch
def test_each_scan_is_a_dated_report_with_summary_and_valid_cbom(desktop, project):
    _activate(desktop)
    veloce_desktop._write_private_json(desktop._settings_path(), {"watch_folders": [str(project)]})
    result = _scan(desktop)
    report = Path(result["output"])
    assert report.name.startswith("qsearch-") and len(report.name) == len("qsearch-20261207-183000")
    summary = (report / "scan-summary.txt").read_text()
    assert "Date and time:" in summary and "UTC:" in summary and "Started by:       Scan now" in summary
    assert "First scan on this computer" in summary
    cbom = json.loads((report / "cbom.cdx.json").read_text())
    assert validate(cbom)[0] == "valid"
    assert cbom["serialNumber"].startswith("urn:uuid:") and cbom["metadata"]["timestamp"].endswith("Z")
    rsa = next(c for c in cbom["components"] if c["name"] == "RSA")
    assert rsa["cryptoProperties"]["algorithmProperties"]["nistQuantumSecurityLevel"] == 0
    # qSearch 1.4 writes the CBOM; Veloce Desktop publishes it unchanged.
    assert not (report / "cbom.qsearch.cdx.json").is_file() and result["cbom"]["enriched"] is False
    assert json.loads((report / "changes.json").read_text())["baseline"] is True
    assert result["changes"]["baseline"] is True
    state = desktop._schedule_view()
    assert state["last_completed_unix"] > 0
    assert abs(state["next_due_unix"] - (state["last_completed_unix"] + 86400)) <= 2


@needs_qsearch
def test_added_algorithms_show_up_in_what_changed(desktop, project):
    _activate(desktop)
    veloce_desktop._write_private_json(desktop._settings_path(), {"watch_folders": [str(project)]})
    _scan(desktop)
    for sub in ("vpn", "api", "kex"):
        shutil.copytree(DEMO / "phase2" / sub, project / sub, dirs_exist_ok=True)
    veloce_desktop.time.sleep(1.1)            # a new scan second -> a new scan id
    result = _scan(desktop, "schedule")
    changes = result["changes"]
    assert changes["baseline"] is False
    assert {"3DES", "DH", "Ed25519", "X25519MLKEM768 hybrid"} <= set(changes["new_algorithms"])
    assert changes["new_findings"] >= 5 and changes["readiness_delta"] > 0
    assert len(changes["trend"]) == 2 and changes["previous_generated_unix"]
    report = Path(result["output"])
    assert "New algorithms:" in (report / "scan-summary.txt").read_text()
    assert "schedule (Veloce open)" in (report / "scan-summary.txt").read_text()
    assert len(list(desktop.report_root().glob("qsearch-*"))) == 2


@needs_qsearch
def test_findings_in_old_reports_and_own_files_are_not_counted(desktop, project):
    _activate(desktop)
    veloce_desktop._write_private_json(desktop._settings_path(), {"watch_folders": [str(project)]})
    first = _scan(desktop)
    # A copy of an old report and a SonarQube file inside the scanned folder.
    shutil.copytree(first["output"], project / "old-report")
    (project / "veloce-sonar-issues.json").write_text('{"rules": [{"name": "ML-KEM ML-DSA X25519MLKEM768"}]}')
    veloce_desktop.time.sleep(1.1)
    second = _scan(desktop)
    # The scanner skips both itself; the app's own filter is the backstop
    # for an older qsearch.exe.
    run_log = (Path(second["output"]) / "qsearch-run.log").read_text()
    assert "skipped_report_folders: 1" in run_log and "skipped_veloce_outputs: 1" in run_log
    assert second["excluded_report_findings"] == 0
    assert all("old-report" not in f["asset"] and "veloce-sonar-issues" not in f["asset"]
               for f in second["findings"])
    assert second["evaluation"]["counts"]["pqc_ready"] == first["evaluation"]["counts"]["pqc_ready"]


@needs_qsearch
def test_old_reports_are_pruned_and_foreign_folders_kept(desktop, project):
    _activate(desktop)
    veloce_desktop._write_private_json(desktop._settings_path(), {
        "watch_folders": [str(project)], "keep_reports": 2})
    foreign = desktop.report_root() / "qsearch-my-notes"
    foreign.mkdir(parents=True)
    for _ in range(3):
        _scan(desktop)
        veloce_desktop.time.sleep(1.05)
    dated = sorted(p for p in desktop.report_root().glob("qsearch-2*"))
    assert len(dated) == 2 and foreign.is_dir()
    assert desktop.latest_report_dir() == dated[-1]
    assert len(desktop._history().run_ids()) == 3         # the trend keeps every run


# ------------------------------------------------------------ schedule

def _task_xml(desktop):
    create = desktop.os_runner.calls[-1]
    assert create[:4] == ["schtasks", "/Create", "/TN", ostask.TASK_NAME] and "/XML" in create
    root = ET.fromstring(Path(create[create.index("/XML") + 1]).read_text(encoding="utf-16"))
    return root, {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}


def test_schedule_registers_and_removes_the_background_task(desktop):
    state = desktop.set_scan_schedule(True, 30, "minutes")
    assert state["interval_seconds"] == 1800 and state["background"]["registered"]
    root, ns = _task_xml(desktop)
    assert root.find(".//t:Repetition/t:Interval", ns).text == "PT30M"
    assert root.find(".//t:MultipleInstancesPolicy", ns).text == "IgnoreNew"
    assert root.find(".//t:LogonType", ns).text == "InteractiveToken"
    assert "--scan-once" in root.find(".//t:Arguments", ns).text
    # Any interval: 90 minutes, 2 weeks; past Task Scheduler's 31-day limit
    # the task checks daily and the scan runs once it is due.
    desktop.set_scan_schedule(True, 90, "minutes")
    assert _task_xml(desktop)[0].find(".//t:Repetition/t:Interval", ns).text == "PT1H30M"
    desktop.set_scan_schedule(True, 2, "weeks")
    assert _task_xml(desktop)[0].find(".//t:Repetition/t:Interval", ns).text == "P14D"
    desktop.set_scan_schedule(True, 8, "weeks")
    assert _task_xml(desktop)[0].find(".//t:Repetition/t:Interval", ns).text == "P1D"
    state = desktop.set_scan_schedule(False, 8, "weeks")
    assert state["enabled"] is False and not state["background"]["registered"]
    assert desktop.os_runner.calls[-1][:2] == ["schtasks", "/Delete"]
    with pytest.raises(ValueError):
        desktop.set_scan_schedule(True, 5, "minutes")


def test_a_refused_task_is_reported(desktop):
    """The schedule is saved and runs while Veloce is open; the page shows
    why the background task is missing."""
    desktop.os_runner = FakeScheduler(fail=True)
    state = desktop.set_scan_schedule(True, 1, "hours")
    assert state["enabled"] and state["interval_seconds"] == 3600
    assert not state["background"]["registered"] and "Access is denied" in state["background"]["detail"]
    assert not desktop._background_owns_schedule()


def test_an_earlier_preset_is_carried_over(desktop):
    veloce_desktop._write_private_json(desktop._settings_path(), {
        "schedule": {"interval": "4h", "chosen": True, "background": {"registered": False}}})
    assert desktop.scan_schedule() == {"enabled": True, "every": 4, "unit": "hours", "interval_seconds": 14400}
    desktop.ensure_background_task()                    # chosen earlier: registered now
    assert _task_xml(desktop)[0] is not None
    stored = json.loads(desktop._settings_path().read_text())
    assert stored["scan_schedule"] == {"enabled": True, "every": 4, "unit": "hours"} and "schedule" not in stored
    veloce_desktop._write_private_json(desktop._settings_path(), {"schedule": {"interval": "off"}})
    assert desktop.scan_schedule()["enabled"] is False


def test_launch_puts_back_a_chosen_task_only(desktop):
    desktop.ensure_background_task()
    assert desktop.os_runner.calls == []                # nothing chosen yet: no task created
    desktop.set_scan_schedule(True, 4, "hours")
    start = desktop._schedule_view()["next_due_unix"]
    desktop.os_runner.calls.clear()
    desktop.ensure_background_task()                    # task in place: its timing is kept
    assert [c[:2] for c in desktop.os_runner.calls] == [["schtasks", "/Query"]]
    assert desktop._schedule_view()["next_due_unix"] == start
    desktop.os_runner.registered = False                # removed outside the app: put back
    desktop.os_runner.calls.clear()
    desktop.ensure_background_task()
    assert desktop.os_runner.calls[-1][:2] == ["schtasks", "/Create"]


def test_the_background_task_owns_the_schedule(desktop, monkeypatch):
    """With the task registered the open app does not run scheduled scans of
    its own, and Next scan is the task's next run."""
    started = []
    monkeypatch.setattr(desktop, "start_discovery", lambda trigger: started.append(trigger))
    _activate(desktop)
    now = int(veloce_desktop.time.time())
    veloce_desktop._write_private_json(desktop._scan_state_path(), {"last_completed_unix": 1})
    desktop.set_scan_schedule(True, 30, "minutes")
    state = desktop._schedule_view()
    assert abs(state["next_due_unix"] - (now + 1800)) <= 2
    desktop.maybe_auto_discover()
    assert started == []
    # Later on, the next run is a whole number of intervals after the start.
    settings = json.loads(desktop._settings_path().read_text())
    settings["scan_schedule_background"]["start_unix"] = now - 4000
    veloce_desktop._write_private_json(desktop._settings_path(), settings)
    assert abs(desktop._schedule_view()["next_due_unix"] - (now - 4000 + 3 * 1800)) <= 2


def test_next_scan_counts_from_a_stopped_attempt_without_a_task(desktop):
    _activate(desktop)
    now = int(veloce_desktop.time.time())
    veloce_desktop._write_private_json(desktop._scan_state_path(), {
        "last_completed_unix": now - 3000, "last_attempt_unix": now - 600, "last_outcome": "stopped"})
    veloce_desktop._write_private_json(desktop._settings_path(), {"schedule": {"interval": "30m"}})
    state = desktop._schedule_view()
    assert state["next_due_unix"] == now - 600 + 1800 and state["last_outcome"] == "stopped"


def test_linux_and_macos_schedulers(tmp_path):
    runner = FakeScheduler()
    linux = ostask.OsScheduler(tmp_path, system="Linux", runner=runner, command=["/x/veloce", "--scan-once"], home=tmp_path)
    assert linux.install(14400).registered
    timer = (tmp_path / ".config/systemd/user/veloce-qsearch.timer").read_text()
    assert "OnUnitActiveSec=14400s" in timer and "Persistent=true" in timer
    assert linux.is_registered() and not linux.remove().registered and not linux.is_registered()
    mac = ostask.OsScheduler(tmp_path, system="Darwin", runner=runner, command=["/x/veloce", "--scan-once"], home=tmp_path)
    assert mac.install(86400).registered
    assert "<integer>86400</integer>" in (tmp_path / "Library/LaunchAgents/com.lightrider.veloce-qsearch.plist").read_text()
    off = ostask.OsScheduler(tmp_path, system="disabled", runner=runner)
    assert not off.install(3600).registered and "VELOCE_BACKGROUND_TASK" in off.install(3600).detail
    with pytest.raises(ValueError):
        linux.install(60)


def test_the_test_suite_never_registers_a_real_task(monkeypatch, tmp_path):
    monkeypatch.setenv("VELOCE_BACKGROUND_TASK", "0")
    monkeypatch.setattr(veloce_desktop, "_user_state_dir", lambda *_: tmp_path)
    service = veloce_desktop.DesktopService("token")
    assert service._os_scheduler().system == "disabled"


def test_schedule_in_app_and_off(desktop, monkeypatch):
    started = []
    monkeypatch.setattr(desktop, "start_discovery", lambda trigger: started.append(trigger))
    _activate(desktop)
    desktop.maybe_auto_discover()
    assert started == ["first"]                        # never scanned -> due
    veloce_desktop._write_private_json(desktop._scan_state_path(), {"last_completed_unix": int(veloce_desktop.time.time())})
    desktop.maybe_auto_discover()
    assert started == ["first"]                        # just scanned -> not due
    desktop.set_scan_schedule(False, 24, "hours")
    veloce_desktop._write_private_json(desktop._scan_state_path(), {"last_completed_unix": 1})
    desktop.maybe_auto_discover()                      # no scheduled scan with the schedule off
    assert started == ["first"]


def test_a_background_scan_shows_as_running(desktop, monkeypatch):
    _activate(desktop)
    monkeypatch.setattr(veloce_desktop, "find_tool", lambda *_: Path("/bin/true"))
    lock = desktop.state_dir / "scan.lock"
    lock.parent.mkdir(parents=True, exist_ok=True)
    lock.write_text("1 1\n")
    assert desktop.start_discovery("manual")["trigger"] == "background"
    overview = desktop.qsearch_overview()
    assert overview["discovery"]["state"] == "running" and overview["discovery"]["trigger"] == "background"


# ------------------------------------------------------- --scan-once

@needs_qsearch
def test_scan_once_is_the_scheduled_run(desktop, project):
    veloce_desktop._write_private_json(desktop._settings_path(), {"watch_folders": [str(project)]})
    assert desktop.scan_once() == 3                       # locked without a key
    _activate(desktop)
    assert desktop.scan_once() == 0
    log = (desktop.state_dir / "logs" / "scheduled-scan.log").read_text()
    assert "skipped: qSearch is locked" in log and " -> " in log and "readiness" in log
    report = desktop.latest_report_dir()
    assert "schedule (background task)" in (report / "scan-summary.txt").read_text()
    assert desktop.scan_once() == 0                       # just ran: skipped
    assert "skipped: last scan finished" in (desktop.state_dir / "logs" / "scheduled-scan.log").read_text()
    with desktop._scan_lock():
        assert desktop.scan_once(force=True) == 0         # another scan holds the lock
    assert "another scan is running" in (desktop.state_dir / "logs" / "scheduled-scan.log").read_text()
    # The open application picks the background result up.
    fresh = veloce_desktop.DesktopService("token")
    fresh.os_runner = FakeScheduler()
    fresh._launch_scan_done = True
    assert fresh.qsearch_overview()["result"]["output"] == str(report)


def test_wake_task_only_when_plugged_in(desktop, monkeypatch):
    """Waking for scans is a second task with the main task's times: wakes
    the computer, starts only on AC power, does not catch up itself."""
    assert desktop._schedule_view()["wake"] is False      # off by default
    desktop.set_scan_schedule(True, 1, "hours")
    state = desktop.set_scan_wake(True)
    assert state["wake"] and state["background"]["wake"] and state["wake_supported"]
    creates = [c for c in desktop.os_runner.calls if c[:2] == ["schtasks", "/Create"]]
    main, wake = creates[-2], creates[-1]
    assert main[3] == ostask.TASK_NAME and wake[3] == ostask.WAKE_TASK_NAME
    ns = {"t": "http://schemas.microsoft.com/windows/2004/02/mit/task"}
    trees = [ET.fromstring(Path(c[c.index("/XML") + 1]).read_text(encoding="utf-16")) for c in (main, wake)]
    value = lambda tree, tag: tree.find(f".//t:{tag}", ns).text
    assert [value(t, "WakeToRun") for t in trees] == ["false", "true"]
    assert [value(t, "DisallowStartIfOnBatteries") for t in trees] == ["false", "true"]
    assert [value(t, "StartWhenAvailable") for t in trees] == ["true", "false"]
    assert value(trees[0], "StartBoundary") == value(trees[1], "StartBoundary")
    # A new interval keeps the wake task; switching wake off deletes it.
    desktop.set_scan_schedule(True, 2, "hours")
    assert desktop.os_runner.calls[-1][3] == ostask.WAKE_TASK_NAME
    state = desktop.set_scan_wake(False)
    assert not state["wake"] and not state["background"]["wake"]
    assert ["schtasks", "/Delete", "/TN", ostask.WAKE_TASK_NAME, "/F"] in desktop.os_runner.calls
    assert desktop.os_runner.calls[-1][3] == ostask.TASK_NAME
    # launchd and systemd user timers cannot wake the computer.
    monkeypatch.setattr(veloce_desktop.platform, "system", lambda: "Linux")
    assert desktop._schedule_view()["wake_supported"] is False
    with pytest.raises(ValueError, match="Windows only"):
        desktop.set_scan_wake(True)


def test_launch_puts_the_wake_task_back(desktop):
    desktop.set_scan_schedule(True, 1, "hours")
    veloce_desktop._write_private_json(desktop._settings_path(), {
        **veloce_desktop._read_json(desktop._settings_path()), "scan_wake": True})
    desktop.os_runner.calls.clear()
    desktop.ensure_background_task()          # wake chosen, wake task missing
    assert [c[3] for c in desktop.os_runner.calls if c[:2] == ["schtasks", "/Create"]] == [
        ostask.TASK_NAME, ostask.WAKE_TASK_NAME]
    desktop.os_runner.calls.clear()
    desktop.ensure_background_task()          # in place: nothing to do
    assert not [c for c in desktop.os_runner.calls if c[:2] == ["schtasks", "/Create"]]


def test_schedule_gap_is_reported(desktop):
    veloce_desktop._write_private_json(desktop._settings_path(), {
        "scan_schedule": {"enabled": True, "every": 1, "unit": "hours"}})
    now = 1_796_902_274
    gap = desktop._schedule_gap(now - int(16.2 * 3600), now)      # 00:48 to 17:01
    assert gap["missed"] == 15 and gap["from_unix"] == now - int(16.2 * 3600)
    assert "15 scheduled scans missed" in veloce_desktop.gap_text(gap)
    assert desktop._schedule_gap(now - 70 * 60, now) is None       # a little late: no gap
    assert desktop._schedule_gap(0, now) is None                   # first scan
    # The schedule changed after the previous scan: not a gap of the computer.
    veloce_desktop._write_private_json(desktop._settings_path(), {
        "scan_schedule": {"enabled": True, "every": 1, "unit": "hours"},
        "scan_schedule_background": {"registered": True, "changed_unix": now - 3600}})
    assert desktop._schedule_gap(now - 16 * 3600, now) is None
    veloce_desktop._write_private_json(desktop._settings_path(), {
        "scan_schedule": {"enabled": False, "every": 1, "unit": "hours"}})
    assert desktop._schedule_gap(now - 16 * 3600, now) is None


@needs_qsearch
def test_missed_scan_catches_up_ten_minutes_after_wake(desktop, project, monkeypatch):
    veloce_desktop._write_private_json(desktop._settings_path(), {
        "watch_folders": [str(project)], "scan_schedule": {"enabled": True, "every": 1, "unit": "hours"}})
    _activate(desktop)
    assert desktop.scan_once() == 0
    state_path = desktop._scan_state_path()

    def asleep_for(hours):
        state = veloce_desktop._read_json(state_path)
        state["last_completed_unix"] = int(veloce_desktop.time.time() - hours * 3600)
        veloce_desktop._write_private_json(state_path, state)

    waits = []

    def fake_sleep(seconds):
        waits.append(seconds)
        view = desktop._schedule_view()                 # the page shows the catch-up time
        assert view["catch_up_unix"] and view["next_due_unix"] == view["catch_up_unix"]

    monkeypatch.setattr(desktop, "_sleep", fake_sleep)
    asleep_for(1.05)                                   # on time: no wait
    assert desktop.scan_once() == 0 and waits == []
    log_path = desktop.state_dir / "logs" / "scheduled-scan.log"
    scans = lambda: log_path.read_text().count(" -> ")
    asleep_for(5)                                      # back after 5 hours: waits, then scans
    before = scans()
    assert desktop.scan_once() == 0
    assert waits == [veloce_desktop.CATCH_UP_DELAY] and scans() == before + 1
    assert not desktop._catch_up_path().exists() and desktop._schedule_view()["catch_up_unix"] == 0
    assert "missed while the computer was off or asleep" in log_path.read_text()
    # Someone pressed Scan now while it waited: no second scan.
    asleep_for(5)
    monkeypatch.setattr(desktop, "_sleep", lambda s: asleep_for(0))
    assert desktop.scan_once() == 0
    assert "skipped: a scan ran while waiting" in (desktop.state_dir / "logs" / "scheduled-scan.log").read_text()


@needs_qsearch
def test_every_cbom_is_signed_by_this_computer(desktop, project):
    from test_cbom_signing import FakeNcrypt
    from desktop.veloce_connect import signing
    pytest.importorskip("cryptography.hazmat.primitives.asymmetric.mldsa")
    api = FakeNcrypt()
    desktop.key_store_factory = lambda: signing.WindowsKeyStore(api)
    veloce_desktop._write_private_json(desktop._settings_path(), {"watch_folders": [str(project)]})
    _activate(desktop)
    _scan(desktop)
    report = desktop.latest_report_dir()
    cbom = json.loads((report / "cbom.cdx.json").read_text(encoding="utf-8"))
    assert [c.valid for c in signing.verify_cbom(cbom)] == [True, True]
    assert validate(cbom)[0] == "valid"
    check = json.loads((report / "signature-check.json").read_text())
    assert check["signed"] and [s["algorithm"] for s in check["signers"]] == ["ML-DSA-65", "ECDSA P-256"]
    assert all(s["valid"] for s in check["signers"])
    assert "Signed by this computer: ML-DSA-65 key" in (report / "scan-summary.txt").read_text()
    assert desktop.discovery_result["cbom"]["signature"]["signed"]
    assert signing.main([str(report / "cbom.cdx.json")]) == 0
    # The same keys sign the next scan.
    veloce_desktop.time.sleep(1.05)
    _scan(desktop)
    again = json.loads((desktop.latest_report_dir() / "signature-check.json").read_text())
    assert [s["key_id"] for s in again["signers"]] == [s["key_id"] for s in check["signers"]]
    # No key storage (Linux, macOS today): the scan goes on, unsigned, and says why.
    desktop.key_store_factory = lambda: None
    veloce_desktop.time.sleep(1.05)
    _scan(desktop)
    report = desktop.latest_report_dir()
    assert "signature" not in json.loads((report / "cbom.cdx.json").read_text(encoding="utf-8"))
    assert "Not signed: CBOM signing uses Windows key storage" in (report / "scan-summary.txt").read_text()
    assert desktop.discovery_result["cbom"]["signature"] == {
        "signed": False, "reason": "CBOM signing uses Windows key storage, not available on this system"}


# ------------------------------------------------------------ Migrate

def test_integration_settings_validation_and_secret_handling(desktop, tmp_path):
    with pytest.raises(ValueError, match="https"):
        desktop.save_integration("splunk", {"url": "ftp://x"})
    with pytest.raises(ValueError, match="unknown setting"):
        desktop.save_integration("splunk", {"password": "x"})
    with pytest.raises(ValueError, match="wrong type"):
        desktop.save_integration("splunk", {"auto": "yes"})
    with pytest.raises(ValueError, match="existing project"):
        desktop.save_integration("sonarqube", {"project_dir": str(tmp_path / "missing")})
    state = desktop.save_integration("splunk", {"url": "https://splunk:8088", "auto": True}, secret="tok-123")
    splunk = state["targets"]["splunk"]
    assert splunk["has_secret"] and splunk["configured"] and splunk["settings"]["auto"]
    assert "tok-123" not in json.dumps(state)              # secrets never go back to the page
    assert "tok-123" not in (desktop.state_dir / "integrations.json").read_text()
    state = desktop.save_integration("splunk", {}, clear_secret=True)
    assert not state["targets"]["splunk"]["has_secret"]
    assert state["targets"]["cbom"]["settings"]["output_dir"].endswith("CBOM exports")


@needs_qsearch
def test_migrate_and_after_every_scan(desktop, project):
    _activate(desktop)
    veloce_desktop._write_private_json(desktop._settings_path(), {"watch_folders": [str(project)]})
    server, hec = mocks.hec("tok")
    with server:
        desktop.save_integration("splunk", {"url": server.url, "auto": True}, secret="tok")
        desktop.save_integration("sonarqube", {"project_dir": str(project), "auto": True})
        desktop.save_integration("cbom", {"auto": True})
        _scan(desktop)
        for _ in range(100):                              # the auto delivery runs in a thread
            status = desktop.integrations_state()["targets"]
            if all(status[t]["last"] for t in ("splunk", "sonarqube", "cbom")):
                break
            veloce_desktop.time.sleep(0.05)
        assert all(status[t]["last"]["ok"] for t in ("splunk", "sonarqube", "cbom")), status
        assert {e["sourcetype"] for e in hec["events"]} >= {"veloce:qsearch:scan", "veloce:qsearch:finding"}
        assert (project / "veloce-sonar-issues.json").is_file()
        exports = list((desktop.report_root() / "CBOM exports").glob("veloce-cbom-*.cdx.json"))
        assert len(exports) == 1 and validate(json.loads(exports[0].read_text()))[0] == "valid"

        # Migrate button: Splunk now, explicitly.
        before = len(hec["events"])
        desktop.send_integrations(["splunk"])
        for _ in range(100):
            if desktop.delivery_job["state"] != "running":
                break
            veloce_desktop.time.sleep(0.05)
        assert desktop.delivery_job["state"] == "complete" and desktop.delivery_job["results"][0]["ok"]
        assert len(hec["events"]) > before
        assert desktop.test_integration("splunk")["ok"]

        # A failed automatic delivery makes the next one send everything again.
        hec["down"] = True
        run = veloce_desktop.load_run(desktop.latest_report_dir(), desktop._report_excludes())
        desktop._deliver("splunk", run, None, {}, "changes", interactive=True)
        assert desktop.integrations_state()["targets"]["splunk"]["last"]["ok"] is False
        hec["down"] = False
        result = desktop.deliver_after_scan(run, {"baseline": False, "new": [], "resolved": []}, {})
        splunk = next(r for r in result if r["target"] == "splunk")
        assert splunk["ok"] and splunk["mode"] == "actionable"


def test_migrate_needs_a_report_and_a_destination(desktop):
    with pytest.raises(ValueError, match="destination"):
        desktop.send_integrations(["nowhere"])
    with pytest.raises(RuntimeError, match="Run a scan first"):
        desktop.send_integrations(["cbom"])


# ------------------------------------------------------------ HTTP API

def test_page_api_routes(desktop):
    server = ThreadingHTTPServer(("127.0.0.1", 0), veloce_desktop.DesktopHandler)
    server.service = desktop
    desktop.server = server
    threading.Thread(target=server.serve_forever, daemon=True).start()
    base = f"http://127.0.0.1:{server.server_address[1]}"

    def call(path, body=None):
        request = urllib.request.Request(base + path, method="POST" if body is not None else "GET",
                                         data=json.dumps(body).encode() if body is not None else None,
                                         headers={"X-Veloce-Token": "token", "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(request) as response:
                return response.status, json.loads(response.read())
        except urllib.error.HTTPError as exc:
            return exc.code, json.loads(exc.read())

    try:
        status, schedule = call("/api/qsearch/schedule", {"enabled": True, "every": 12, "unit": "hours"})
        assert status == 200 and schedule["interval_seconds"] == 43200 and schedule["background"]["registered"]
        assert call("/api/qsearch/schedule", {"enabled": True, "every": "x", "unit": "hours"})[0] == 400
        status, state = call("/api/integrations/save", {"target": "cbom", "settings": {"auto": True}})
        assert status == 200 and state["targets"]["cbom"]["settings"]["auto"] is True
        assert call("/api/integrations")[1]["targets"]["splunk"]["configured"] is False
        assert call("/api/integrations/test", {"target": "splunk"})[1]["ok"] is False
        assert call("/api/integrations/send", {"targets": "splunk"})[0] == 400
        status, tls = call("/api/qsearch/endpoints", {"action": "add", "endpoint": "https://www.example.com/, example.org:8443"})
        assert status == 200 and [e["endpoint"] for e in tls["endpoints"]] == ["www.example.com", "example.org:8443"]
        assert call("/api/qsearch/endpoints", {"action": "add", "endpoint": "bad_host!.com"})[0] == 400
        status, tls = call("/api/qsearch/endpoints", {"action": "remove", "endpoint": "www.example.com"})
        assert [e["endpoint"] for e in tls["endpoints"]] == ["example.org:8443"]
    finally:
        server.shutdown()
        server.server_close()


# ------------------------------------------- stuck scans and Stop scan

def _sleeper(seconds=60):
    import subprocess as sp
    return sp.Popen([sys.executable, "-c", f"import time; time.sleep({seconds})"])


def test_a_lock_left_by_a_killed_scan_is_cleared(desktop, monkeypatch):
    """The app was closed (Ctrl+C) during a scan: its lock must not leave the
    page on "scanning" for hours, and a new scan must be able to start."""
    _activate(desktop)
    monkeypatch.setattr(veloce_desktop, "find_tool", lambda *_: Path("/bin/true"))
    dead = _sleeper(0)
    dead.wait()
    lock = desktop.state_dir / "scan.lock"
    lock.parent.mkdir(parents=True, exist_ok=True)
    lock.write_text(f"{dead.pid} 1\n")
    assert desktop._background_scan_running() is False
    assert not lock.exists()
    with desktop._scan_lock():          # and the lock can be taken again
        pass


def test_a_live_background_scan_blocks_and_can_be_stopped(desktop, monkeypatch):
    _activate(desktop)
    monkeypatch.setattr(veloce_desktop, "find_tool", lambda *_: Path("/bin/true"))
    owner, child = _sleeper(), _sleeper()
    try:
        lock = desktop.state_dir / "scan.lock"
        lock.parent.mkdir(parents=True, exist_ok=True)
        lock.write_text(f"{owner.pid} 1\n")
        desktop._scan_proc_path().write_text(str(child.pid))
        assert desktop.start_discovery("manual")["trigger"] == "background"
        assert desktop.stop_discovery() == {"stopped": "background"}
        assert owner.wait(10) is not None and child.wait(10) is not None
        assert not lock.exists() and desktop._background_scan_running() is False
        assert desktop._scan_state()["last_outcome"] == "stopped"
    finally:
        for p in (owner, child):
            if p.poll() is None:
                p.kill()


def test_stop_scan_stops_qsearch_and_the_schedule_waits(desktop, tmp_path, monkeypatch):
    _activate(desktop)
    slow = tmp_path / "slow-qsearch"
    slow.write_text("#!/bin/sh\nsleep 60\n")
    slow.chmod(0o755)
    started = []
    monkeypatch.setattr(veloce_desktop, "find_tool", lambda *_: slow)
    desktop.start_discovery("manual")
    for _ in range(100):
        if desktop._scan_proc is not None:
            break
        veloce_desktop.time.sleep(0.05)
    assert desktop._scan_proc is not None
    assert desktop.stop_discovery() == {"stopped": "scan"}
    for _ in range(200):
        if desktop.discovery["state"] != "running":
            break
        veloce_desktop.time.sleep(0.05)
    assert desktop.discovery["state"] == "stopped" and desktop.discovery["error"] is None
    assert not (desktop.state_dir / "scan.lock").exists()
    assert not list(desktop.report_root().glob(".qsearch-staging-*"))
    # A stopped (or failing) scan is not restarted by the schedule right away.
    monkeypatch.setattr(desktop, "start_discovery", lambda trigger: started.append(trigger))
    desktop.maybe_auto_discover()
    assert started == []


# ------------------------------------------- external TLS check

@needs_qsearch
def test_each_scan_checks_the_external_endpoints(desktop, project):
    from test_tls_check import FakeTls, _server_hello
    pq = FakeTls(lambda shares: _server_hello(group=0x11EC))
    old = FakeTls(lambda shares: _server_hello(group=0x001D))
    try:
        _activate(desktop)
        veloce_desktop._write_private_json(desktop._settings_path(), {"watch_folders": [str(project)]})
        desktop.set_tls_endpoint("add", f"localhost:{pq.port} localhost:{old.port} 127.0.0.1:1")
        result = _scan(desktop)
    finally:
        pq.close()
        old.close()
    report = Path(result["output"])
    checked = json.loads((report / "tls-check.json").read_text())["results"]
    assert [r.get("post_quantum") for r in checked] == [True, False, None]
    summary = (report / "scan-summary.txt").read_text()
    # The fake servers send no certificate the check can read, so a post-quantum
    # key exchange alone is not reported as READY.
    assert f"localhost:{pq.port}: KEY EXCHANGE READY (authentication not checked)" in summary
    assert f"localhost:{old.port}: NOT READY" in summary
    assert "127.0.0.1:1: not checked" in summary
    findings = json.loads((report / "findings.json").read_text())["findings"]
    tls = [f for f in findings if f["collector"] == "external-tls"]
    assert {(f["algorithm"], f["classification"]) for f in tls} == {
        ("X25519MLKEM768 hybrid", "pqc-ready"), ("X25519", "quantum-vulnerable")}
    cbom = json.loads((report / "cbom.cdx.json").read_text())
    assert validate(cbom)[0] == "valid" and any(c["name"] == "X25519MLKEM768" for c in cbom["components"])
    state = desktop.tls_state()
    assert [e.get("post_quantum") for e in state["endpoints"]] == [True, False, None]
    assert desktop.qsearch_overview()["tls"]["checked_unix"] > 0


@needs_qsearch
def test_r2_destination(desktop, project):
    _activate(desktop)
    veloce_desktop._write_private_json(desktop._settings_path(), {"watch_folders": [str(project)]})
    with pytest.raises(ValueError, match="32-character"):
        desktop.save_integration("r2", {"account_id": "not-an-id"})
    server, s3 = mocks.s3()
    with server:
        state = desktop.save_integration("r2", {"endpoint": server.url, "bucket": "veloce-cboms",
                                                "access_key_id": "AK", "auto": True}, secret="SECRET")
        assert state["targets"]["r2"]["configured"] and state["targets"]["r2"]["has_secret"]
        assert "SECRET" not in json.dumps(state)
        assert desktop.test_integration("r2")["ok"]
        _scan(desktop)
        for _ in range(100):
            last = desktop.integrations_state()["targets"]["r2"]["last"]
            if last:
                break
            veloce_desktop.time.sleep(0.05)
    assert last["ok"], last
    keys = sorted(s3["objects"])
    assert len(keys) == 3 and keys[-1].endswith("/latest/cbom.cdx.json")
    summary = json.loads(next(v for k, v in s3["objects"].items() if k.endswith("summary.json"))[0])
    assert summary["findings_total"] > 0 and summary["changes"]["baseline"] is True


# ------------------------------------------- page tidying (fix 2)

def test_skip_folders_keep_reports_and_page_grouping(desktop, project, monkeypatch, tmp_path):
    _activate(desktop)
    skipped = project / "vendor-copy"
    skipped.mkdir()
    (skipped / "x.c").write_text("RSA_generate_key(2048);\n")
    veloce_desktop._write_private_json(desktop._settings_path(), {"watch_folders": [str(project)]})
    monkeypatch.setattr(desktop, "maybe_auto_discover", lambda *a, **k: None)
    assert desktop.set_skip_folder("add", str(skipped)) == [str(skipped.resolve())]
    with pytest.raises(ValueError):
        desktop.set_skip_folder("add", str(tmp_path / "missing"))
    result = _scan(desktop)
    assert not any("vendor-copy" in f["asset"] for f in result["findings"])
    assert desktop.qsearch_overview()["skip_folders"] == [str(skipped.resolve())]
    # Reports kept: validated, stored, and shown with the size of a report.
    view = desktop.set_keep_reports(3)
    assert view["keep_reports"] == 3 and view["report_bytes"] > 0
    for bad in (1, 501, "5", True):
        with pytest.raises(ValueError):
            desktop.set_keep_reports(bad)
    # Registered Windows algorithms: one row per status on the page.
    rows = veloce_desktop._page_assets([
        {"name": "RSA", "classification": "quantum-vulnerable", "priority": "P1", "occurrences": 4, "target": "x"},
        {"name": "Windows CNG algorithm: DES", "classification": "quantum-vulnerable", "priority": "P3",
         "occurrences": 1, "target": "AES-256-GCM", "risk": "medium"},
        {"name": "Windows CNG algorithm: RSA", "classification": "quantum-vulnerable", "priority": "P2",
         "occurrences": 1, "target": "ML-KEM-768", "risk": "high"},
        {"name": "Windows CNG algorithm: ML-KEM", "classification": "pqc-ready", "priority": "none",
         "occurrences": 1, "target": ""},
    ])
    assert [r["name"] for r in rows] == ["RSA", "Windows CNG: 2 registered (DES, RSA)", "Windows CNG: 1 registered (ML-KEM)"]
    assert rows[1]["priority"] == "P2" and rows[1]["risk"] == "high" and rows[1]["target"] == "per algorithm (see the CBOM)"
