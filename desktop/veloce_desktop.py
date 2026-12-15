#!/usr/bin/env python3
"""Veloce Desktop: local qSearch UI and live FIPS status dashboard.

The application binds only to a random loopback port, opens the system browser,
and requires an unguessable token for every API request. Cryptography remains in
the native Veloce agent; this process only invokes the qSearch and Veloce CLIs.

qSearch is enabled by a Lightrider API key (spec 4.9). Once a key is active,
discovery runs automatically and the page shows the resulting CBOM and
evaluation (spec 4.8). The only network request this process makes is the
key check against the Lightrider EMS; with no key stored it makes none.
"""
from __future__ import annotations

import argparse
import contextlib
import hashlib
import json
import os
import platform
import re
import secrets
import shutil
import ssl
import subprocess
import sys
import threading
import time
import urllib.error
import urllib.request
import uuid
import webbrowser
from http import HTTPStatus
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Callable, Dict, List, Optional, Sequence, Tuple
from urllib.parse import urlparse

try:  # imported as desktop.veloce_desktop (tests) ...
    from .veloce_connect.cbom import asset_kind, build_cbom
    from .veloce_connect.history import History, RunLock, lock_owner
    from .veloce_connect.procs import pid_alive, terminate_pid
    from .veloce_connect.http import HttpClient
    from .veloce_connect.model import PRIORITY_ORDER, RISK_ORDER, Run, load_run
    from .veloce_connect.ostask import LEGACY_INTERVALS, MAX_REPEAT, OsScheduler, TaskStatus
    from .veloce_connect.records import build_records
    from .veloce_connect.secrets import SecretStore, resolve as resolve_secret
    from .veloce_connect import netcapture, netscan, pqctls, publicsuffix, signing, tlsprobe
    from .veloce_connect.sinks.cbom_file import CbomFileSink
    from .veloce_connect.sinks.lightrider import DEFAULT_URL as LIGHTRIDER_URL, LightriderPlatformSink
    from .veloce_connect.sinks.r2 import R2Sink
    from .veloce_connect.sinks.sentinel import CLOUDS as SENTINEL_CLOUDS, SentinelSink
    from .veloce_connect.sinks.sonarqube import SonarQubeSink
    from .veloce_connect.sinks.splunk import SplunkHecSink
except ImportError:  # ... or run as a script / PyInstaller entry point
    from veloce_connect.cbom import asset_kind, build_cbom
    from veloce_connect.history import History, RunLock, lock_owner
    from veloce_connect.procs import pid_alive, terminate_pid
    from veloce_connect.http import HttpClient
    from veloce_connect.model import PRIORITY_ORDER, RISK_ORDER, Run, load_run
    from veloce_connect.ostask import LEGACY_INTERVALS, MAX_REPEAT, OsScheduler, TaskStatus
    from veloce_connect.records import build_records
    from veloce_connect.secrets import SecretStore, resolve as resolve_secret
    from veloce_connect import netcapture, netscan, pqctls, publicsuffix, signing, tlsprobe
    from veloce_connect.sinks.cbom_file import CbomFileSink
    from veloce_connect.sinks.lightrider import DEFAULT_URL as LIGHTRIDER_URL, LightriderPlatformSink
    from veloce_connect.sinks.r2 import R2Sink
    from veloce_connect.sinks.sentinel import CLOUDS as SENTINEL_CLOUDS, SentinelSink
    from veloce_connect.sinks.sonarqube import SonarQubeSink
    from veloce_connect.sinks.splunk import SplunkHecSink


APP_VERSION = "1.4.0"
MAX_REQUEST_BYTES = 64 * 1024
# Lightrider EMS egress and its receipt verification key (GET /v1/pubkey).
EMS_ENDPOINT = "https://ems.lightriderinc.com"
EMS_PUBKEY_HEX = "cdec782a5dccf410739222245344883ca70d9a5788948f83a15cf94da3e355bf"
MAX_UI_FINDINGS = 500
MAX_UI_ASSETS = 300
MAX_WATCH_FOLDERS = 16
# Lightrider API key (spec 4.9): re-checked daily; a key that was valid stays
# usable offline for the grace period; an unreachable service is retried hourly.
LICENSE_RECHECK_SECONDS = 24 * 3600
LICENSE_RETRY_SECONDS = 3600
LICENSE_GRACE_SECONDS = 30 * 24 * 3600
API_KEY_PATTERN = re.compile(r"lr_[A-Za-z0-9_-]{8,253}")
# Key-exchange messages and key handles (spec 6.4), as the CLI prints them.
KEX_MESSAGE_PATTERN = re.compile(
    r"VELOCE-KEX1\.(PK|CT)\.[A-Za-z0-9_-]{16,4096}\.[0-9a-f]{8}")
KEX_HANDLE_PATTERN = re.compile(r"vlk-[0-9a-f]{32}")
KEX_OFFER_FIELDS = ("algorithm", "standard", "elapsed_us", "public_key_bytes",
                    "public_key_sha256", "message")
# Scan schedule (spec 4.8): how often automatic discovery repeats. The client
# sets the interval; these are the default and the accepted range.
SCHEDULE_UNITS = {"minutes": 60, "hours": 3600, "days": 86400, "weeks": 604800}
SCHEDULE_DEFAULT = {"enabled": True, "every": 24, "unit": "hours"}
SCHEDULE_MIN_SECONDS = 15 * 60
# A scheduled scan missed while the computer was off or asleep runs this long
# after it is back (not during start-up), when it is more than
# CATCH_UP_GRACE late.
CATCH_UP_DELAY = 600
CATCH_UP_GRACE = 300
SCHEDULE_MAX_SECONDS = 366 * 86400
SCHEDULER_TICK_SECONDS = 30.0
# Once a schedule is saved, an operating-system task (ostask.py) also runs
# it while the application is closed; the in-app timer then stands aside.
# Every run is a dated report folder; the newest KEEP_REPORTS are kept (a
# whole-disk report is about 55 MB). Run summaries for the trend are smaller.
REPORT_PREFIX = "qsearch-"
KEEP_REPORTS = 10
HISTORY_RUNS = 200
TREND_POINTS = 30
MAX_UI_CHANGES = 50
SCAN_LOCK_MAX_AGE = 6 * 3600
EXTRA_REPORT_FILES = ("scan-summary.txt", "changes.json", "cbom.qsearch.cdx.json", "tls-check.json",
                      "network-discovery.json", "signature-check.json")
NETWORK_CAPTURE_SECONDS = (30, 60, 120, 300)
TRIGGER_LABELS = {
    "scheduled": "schedule (background task)", "schedule": "schedule (Veloce open)",
    "first": "first scan",
    "launch": "Veloce Desktop start", "manual": "Scan now", "activation": "API key activation",
    "folders": "scan scope change",
}
# Where "Migrate" sends the CBOM. Secrets are stored apart (Windows DPAPI).
INTEGRATION_DEFAULTS: Dict[str, Dict[str, Any]] = {
    # The Light Rider PQC platform's Dashboard, with the activated Light Rider
    # Cloud API key (no secret of its own). Off by default: findings name
    # files and this computer, and some sites may not send them to a cloud.
    "lightrider": {"url": LIGHTRIDER_URL, "auto": False},
    "splunk": {"url": "", "index": "", "verify_tls": True, "ca_file": "", "auto": False},
    "sentinel": {"cloud": "public", "tenant_id": "", "client_id": "", "ingestion_endpoint": "",
                 "dcr_immutable_id": "", "stream_name": "Custom-VeloceQSearch", "auto": False},
    "sonarqube": {"project_dir": "", "include_pqc_ready": False, "auto": False},
    "cbom": {"output_dir": "", "auto": False},
    "r2": {"account_id": "", "bucket": "", "access_key_id": "", "prefix": "veloce", "endpoint": "",
           "verify_tls": True, "auto": False},
}
INTEGRATION_SECRETS = {"splunk": "splunk_token", "sentinel": "sentinel_client_secret",
                       "r2": "r2_secret_access_key"}
INTEGRATION_SECRET_ENV = {"splunk": "VELOCE_SPLUNK_HEC_TOKEN",
                          "sentinel": "VELOCE_SENTINEL_CLIENT_SECRET",
                          "r2": "VELOCE_R2_SECRET_ACCESS_KEY"}
REPORT_FILES = (
    "findings.json", "findings.csv", "cbom.cdx.json", "evaluation.json",
    "m2302-inventory.json", "m2302-inventory.csv", "executive-summary.txt",
    "workbook-discovery-findings.csv", "workbook-scanning-log.csv",
    "qsearch-run.log",
)
# ISRG Root X1, the trust anchor the agent pins for the same service
# (agent/src/ems_client.cpp). VELOCE_EMS_CA_FILE overrides it.
EMS_ROOT_CA_PEM = """\
-----BEGIN CERTIFICATE-----
MIIFazCCA1OgAwIBAgIRAIIQz7DSQONZRGPgu2OCiwAwDQYJKoZIhvcNAQELBQAw
TzELMAkGA1UEBhMCVVMxKTAnBgNVBAoTIEludGVybmV0IFNlY3VyaXR5IFJlc2Vh
cmNoIEdyb3VwMRUwEwYDVQQDEwxJU1JHIFJvb3QgWDEwHhcNMTUwNjA0MTEwNDM4
WhcNMzUwNjA0MTEwNDM4WjBPMQswCQYDVQQGEwJVUzEpMCcGA1UEChMgSW50ZXJu
ZXQgU2VjdXJpdHkgUmVzZWFyY2ggR3JvdXAxFTATBgNVBAMTDElTUkcgUm9vdCBY
MTCCAiIwDQYJKoZIhvcNAQEBBQADggIPADCCAgoCggIBAK3oJHP0FDfzm54rVygc
h77ct984kIxuPOZXoHj3dcKi/vVqbvYATyjb3miGbESTtrFj/RQSa78f0uoxmyF+
0TM8ukj13Xnfs7j/EvEhmkvBioZxaUpmZmyPfjxwv60pIgbz5MDmgK7iS4+3mX6U
A5/TR5d8mUgjU+g4rk8Kb4Mu0UlXjIB0ttov0DiNewNwIRt18jA8+o+u3dpjq+sW
T8KOEUt+zwvo/7V3LvSye0rgTBIlDHCNAymg4VMk7BPZ7hm/ELNKjD+Jo2FR3qyH
B5T0Y3HsLuJvW5iB4YlcNHlsdu87kGJ55tukmi8mxdAQ4Q7e2RCOFvu396j3x+UC
B5iPNgiV5+I3lg02dZ77DnKxHZu8A/lJBdiB3QW0KtZB6awBdpUKD9jf1b0SHzUv
KBds0pjBqAlkd25HN7rOrFleaJ1/ctaJxQZBKT5ZPt0m9STJEadao0xAH0ahmbWn
OlFuhjuefXKnEgV4We0+UXgVCwOPjdAvBbI+e0ocS3MFEvzG6uBQE3xDk3SzynTn
jh8BCNAw1FtxNrQHusEwMFxIt4I7mKZ9YIqioymCzLq9gwQbooMDQaHWBfEbwrbw
qHyGO0aoSCqI3Haadr8faqU9GY/rOPNk3sgrDQoo//fb4hVC1CLQJ13hef4Y53CI
rU7m2Ys6xt0nUW7/vGT1M0NPAgMBAAGjQjBAMA4GA1UdDwEB/wQEAwIBBjAPBgNV
HRMBAf8EBTADAQH/MB0GA1UdDgQWBBR5tFnme7bl5AFzgAiIyBpY9umbbjANBgkq
hkiG9w0BAQsFAAOCAgEAVR9YqbyyqFDQDLHYGmkgJykIrGF1XIpu+ILlaS/V9lZL
ubhzEFnTIZd+50xx+7LSYK05qAvqFyFWhfFQDlnrzuBZ6brJFe+GnY+EgPbk6ZGQ
3BebYhtF8GaV0nxvwuo77x/Py9auJ/GpsMiu/X1+mvoiBOv/2X/qkSsisRcOj/KK
NFtY2PwByVS5uCbMiogziUwthDyC3+6WVwW6LLv3xLfHTjuCvjHIInNzktHCgKQ5
ORAzI4JMPJ+GslWYHb4phowim57iaztXOoJwTdwJx4nLCgdNbOhdjsnvzqvHu7Ur
TkXWStAmzOVyyghqpZXjFaH3pO3JLF+l+/+sKAIuvtd7u+Nxe5AW0wdeRlN8NwdC
jNPElpzVmbUq4JUagEiuTDkHzsxHpFKVK7q4+63SM1N95R1NbdWhscdCb+ZAJzVc
oyi3B43njTOQ5yOf+1CceWxG1bQVs5ZufpsMljq4Ui0/1lvh+wjChP4kqKOJ2qxq
4RgqsahDYVvTH9w7jXbyLeiNdd8XM2w9U/t7y0Ff/9yi0GE44Za4rF2LN9d11TPA
mRGunUHBcnWEvgJBQl9nJEiU0Zsnvgc/ubhPgXRR4Xq37Z0j4r7g1SgEEzwxA57d
emyPxgcYxn/eR44/KJ4EBs+lVDR3veyJm+kXQ99b21/+jh5Xos1AnX5iItreGCc=
-----END CERTIFICATE-----
"""


def _bundle_root() -> Path:
    frozen_root = getattr(sys, "_MEIPASS", None)
    if frozen_root:
        return Path(frozen_root)
    return Path(__file__).resolve().parent.parent


def _executable_dir() -> Path:
    if getattr(sys, "frozen", False):
        return Path(sys.executable).resolve().parent
    return Path(__file__).resolve().parent.parent


def _tool_name(name: str) -> str:
    return f"{name}.exe" if os.name == "nt" else name


def _user_state_dir(system: Optional[str] = None) -> Path:
    system = system or platform.system()
    if system == "Windows":
        return (Path(os.environ.get("LOCALAPPDATA", str(Path.home()))) /
                "Lightrider" / "Veloce")
    if system == "Darwin":
        return Path.home() / "Library" / "Application Support" / "Veloce"
    return Path.home() / ".veloce"


def _default_entropy_source(machine: Optional[str] = None) -> str:
    machine = (machine or platform.machine()).lower()
    return "rdseed" if machine in ("x86_64", "amd64", "x64") else "os-drbg"


def _discovery_only_message(manifest: Optional[Dict[str, Any]],
                            default: str) -> str:
    if manifest and manifest.get("mode") == "discovery-only":
        return ("This release is discovery-only: qSearch is fully available, "
                "the FIPS runtime is not packaged, and the dashboard shows no "
                "live data by design.")
    return default


def find_tool(name: str, env_name: str) -> Optional[Path]:
    """Find a packaged/native tool without using a shell search path blindly."""
    candidates: List[Path] = []
    configured = os.environ.get(env_name)
    if configured:
        candidates.append(Path(configured).expanduser())
    executable = _tool_name(name)
    root = _bundle_root()
    exe_dir = _executable_dir()
    candidates.extend([
        root / "bin" / executable,
        exe_dir / "bin" / executable,
        exe_dir / executable,
        root / "build" / "bin" / executable,
    ])
    if os.name == "nt" and name == "qsearch":
        # The scanner of an installed Veloce Desktop, for runs from source and
        # for the scheduled task (which does not inherit a terminal's
        # variables). Only qsearch: the CLI there belongs to that install.
        for base in (os.environ.get("ProgramW6432"), os.environ.get("ProgramFiles")):
            if base:
                candidates.append(Path(base) / "Veloce" / "_internal" / "bin" / executable)
    on_path = shutil.which(executable)
    if on_path:
        candidates.append(Path(on_path))
    for candidate in candidates:
        if candidate.is_file():
            return candidate.resolve()
    return None


def _subprocess_kwargs() -> Dict[str, Any]:
    if os.name == "nt":
        return {"creationflags": getattr(subprocess, "CREATE_NO_WINDOW", 0)}
    return {}


# Windows error codes returned when an application control policy (Smart App
# Control, App Control for Business, AppLocker) refuses to start a program.
POLICY_BLOCK_WINERRORS = (4551, 1260)


def launch_error(exc: OSError, program: str) -> RuntimeError:
    """A readable error for a helper program that could not be started."""
    if getattr(exc, "winerror", None) in POLICY_BLOCK_WINERRORS:
        return RuntimeError(
            f"Windows blocked {program} with an application control policy "
            "(Smart App Control, or a policy set by your organization). "
            "Veloce did not run it. Install Veloce with the MSI instead of "
            "running it from a download folder; if it is still blocked, the "
            "policy must allow Veloce or the build must be code-signed.")
    return RuntimeError(f"Cannot start {program}: {exc}")


def run_json_command(command: List[str], timeout: int = 20) -> Dict[str, Any]:
    try:
        completed = subprocess.run(
            command,
            capture_output=True,
            text=True,
            timeout=timeout,
            check=False,
            **_subprocess_kwargs(),
        )
    except OSError as exc:
        raise launch_error(exc, re.split(r"[\\/]", command[0])[-1]) from exc
    if completed.returncode != 0:
        detail = completed.stderr.strip() or completed.stdout.strip()
        raise RuntimeError(detail or f"command exited {completed.returncode}")
    try:
        value = json.loads(completed.stdout)
    except json.JSONDecodeError as exc:
        raise RuntimeError("native command returned invalid JSON") from exc
    if isinstance(value, dict) and "ok" in value:
        if value.get("ok") is True and isinstance(value.get("result"), dict):
            return value["result"]
        error = value.get("error") or {}
        raise RuntimeError(error.get("message", "native command failed"))
    if not isinstance(value, dict):
        raise RuntimeError("native command returned a non-object JSON value")
    return value


def _record_candidates(file_name: str) -> List[Path]:
    root = _bundle_root()
    exe_dir = _executable_dir()
    return [
        root / "lib" / file_name,
        exe_dir / "lib" / file_name,
        root / "build" / "lib" / "fips" / "build-record.json"
        if file_name.startswith("wolfcrypt") else
        root / "build" / "lib" / "pqc" / "build-record.json",
    ]


def load_record(file_name: str) -> Optional[Dict[str, Any]]:
    for candidate in _record_candidates(file_name):
        try:
            value = json.loads(candidate.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        if isinstance(value, dict):
            value["_record_path"] = str(candidate.resolve())
            return value
    return None


def summarize_findings(document: Dict[str, Any]) -> Dict[str, Any]:
    findings = document.get("findings")
    if not isinstance(findings, list):
        findings = []
    counts = {"total": len(findings), "quantum_vulnerable": 0,
              "high_risk": 0, "pqc_ready": 0}
    by_algorithm: Dict[str, int] = {}
    clean: List[Dict[str, Any]] = []
    for item in findings:
        if not isinstance(item, dict):
            continue
        classification = item.get("classification")
        risk = item.get("risk")
        if classification == "quantum-vulnerable":
            counts["quantum_vulnerable"] += 1
        if classification == "pqc-ready":
            counts["pqc_ready"] += 1
        if risk == "high":
            counts["high_risk"] += 1
        algorithm = str(item.get("algorithm", "Unknown"))
        by_algorithm[algorithm] = by_algorithm.get(algorithm, 0) + 1
        if len(clean) < MAX_UI_FINDINGS:
            clean.append({
                "algorithm": algorithm,
                "classification": str(classification or "context"),
                "risk": str(risk or "info"),
                "asset": str(item.get("asset", "")),
                "evidence": str(item.get("source_of_evidence", "")),
                "service": str(item.get("cryptographic_service", "")),
                "priority": str(item.get("priority", "none")),
                "target": str(item.get("target", "")),
                "collector": str(item.get("collector", "")),
            })
    top = sorted(by_algorithm.items(), key=lambda item: (-item[1], item[0]))[:10]
    return {
        "scan_root": str(document.get("scan_root", "")),
        "files_scanned": int(document.get("files_scanned", 0) or 0),
        "counts": counts,
        "top_algorithms": [{"algorithm": name, "count": count}
                           for name, count in top],
        "findings": clean,
        "findings_truncated": len(clean) < len(findings),
    }


def _ems_endpoint() -> str:
    return os.environ.get("VELOCE_EMS_ENDPOINT", EMS_ENDPOINT).rstrip("/")


def verify_api_key(api_key: str, endpoint: Optional[str] = None,
                   timeout: float = 10.0) -> Tuple[str, str]:
    """Ask the Lightrider EMS whether an API key is accepted.

    Returns (verdict, detail) with verdict valid, invalid, or unreachable.
    The EMS resolves the Bearer key on its draw endpoints and answers 401 for
    a key the control plane refuses, so the check is one authenticated
    one-byte request; the response body is discarded unread.
    """
    endpoint = (endpoint or _ems_endpoint()).rstrip("/")
    if not endpoint.lower().startswith("https://"):
        return "unreachable", "the EMS endpoint must use https"
    ca_file = os.environ.get("VELOCE_EMS_CA_FILE")
    try:
        context = (ssl.create_default_context(cafile=ca_file) if ca_file
                   else ssl.create_default_context(cadata=EMS_ROOT_CA_PEM))
    except (OSError, ssl.SSLError) as exc:
        return "unreachable", f"cannot load the EMS trust anchor: {exc}"
    body = json.dumps({
        "bytes": 1,
        "policy": "fastest_available",
        "application_id": "veloce-desktop-activation",
        "client_nonce": secrets.token_hex(16),
    }).encode("utf-8")
    request = urllib.request.Request(
        f"{endpoint}/v1/entropy/request", data=body, method="POST",
        headers={"Authorization": f"Bearer {api_key}",
                 "Content-Type": "application/json",
                 "User-Agent": f"VeloceDesktop/{APP_VERSION}"})
    try:
        with urllib.request.urlopen(request, timeout=timeout,
                                    context=context) as response:
            status = response.status
    except urllib.error.HTTPError as exc:
        status = exc.code
    except (urllib.error.URLError, OSError, ssl.SSLError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        return "unreachable", f"Lightrider EMS is unreachable: {reason}"
    if status == 200:
        return "valid", "accepted by the Lightrider EMS"
    if status == 401:
        return "invalid", "the Lightrider EMS does not recognize this API key"
    if status in (403, 429):
        # The key is known; a plan or quota limit applies to entropy draws.
        return "valid", f"accepted by the Lightrider EMS (HTTP {status} on the draw)"
    return "unreachable", f"Lightrider EMS answered HTTP {status}"


# Lightrider platform account keys (lr_live_...) are issued at
# entropy.lightriderinc.com/developers and are a different key store from the
# EMS keys issued at ems.lightriderinc.com/account. Either enables qSearch.
PLATFORM_ENDPOINT = "https://entropy.lightriderinc.com"
PLATFORM_KEY_PREFIXES = ("lr_live_", "lr_test_")


def _platform_endpoint() -> str:
    return os.environ.get("VELOCE_PLATFORM_ENDPOINT", PLATFORM_ENDPOINT).rstrip("/")


def verify_platform_key(api_key: str, endpoint: Optional[str] = None,
                        timeout: float = 10.0) -> Tuple[str, str]:
    """Ask the Lightrider platform whether an account API key is accepted.

    Returns (verdict, detail) like verify_api_key. The check is one
    authenticated GET of the source list: it draws no entropy and spends no
    credits; the response body is discarded unread.
    """
    endpoint = (endpoint or _platform_endpoint()).rstrip("/")
    if not endpoint.lower().startswith("https://"):
        return "unreachable", "the Lightrider platform endpoint must use https"
    ca_file = os.environ.get("VELOCE_PLATFORM_CA_FILE")
    try:
        context = ssl.create_default_context(cafile=ca_file or None)
        # A packaged macOS Python has no trust store of its own.
        system_roots = Path("/etc/ssl/cert.pem")
        if not ca_file and platform.system() == "Darwin" and system_roots.is_file():
            context.load_verify_locations(cafile=str(system_roots))
    except (OSError, ssl.SSLError) as exc:
        return "unreachable", f"cannot load the system trust store: {exc}"
    request = urllib.request.Request(
        f"{endpoint}/api/v1/sources", method="GET",
        headers={"Authorization": f"Bearer {api_key}",
                 "User-Agent": f"VeloceDesktop/{APP_VERSION}"})
    try:
        with urllib.request.urlopen(request, timeout=timeout,
                                    context=context) as response:
            status = response.status
    except urllib.error.HTTPError as exc:
        status = exc.code
    except (urllib.error.URLError, OSError, ssl.SSLError, ValueError) as exc:
        reason = getattr(exc, "reason", exc)
        return "unreachable", f"the Lightrider platform is unreachable: {reason}"
    if status == 200:
        return "valid", "accepted by the Lightrider platform"
    if status == 401:
        return "invalid", "the Lightrider platform does not recognize this API key"
    if status in (402, 403, 429):
        # The key is known; a credit, plan or rate limit applies to draws.
        return "valid", f"accepted by the Lightrider platform (HTTP {status})"
    return "unreachable", f"the Lightrider platform answered HTTP {status}"


def verify_lightrider_key(api_key: str,
                          service: Optional[str] = None) -> Tuple[str, str, str]:
    """Check a key with the service that issued it.

    Returns (verdict, detail, service) with service "ems" or "platform". A
    key with a platform prefix goes to the platform only. Any other key goes
    to the EMS; when the EMS does not know it, the platform is asked, so an
    account key in an unexpected format is still accepted. `service` repeats
    a check with the service that accepted the key before.
    """
    if service == "platform" or (service is None and
                                 api_key.startswith(PLATFORM_KEY_PREFIXES)):
        verdict, detail = verify_platform_key(api_key)
        return verdict, detail, "platform"
    verdict, detail = verify_api_key(api_key)
    if verdict != "invalid" or service == "ems":
        return verdict, detail, "ems"
    platform_verdict, platform_detail = verify_platform_key(api_key)
    if platform_verdict == "valid":
        return platform_verdict, platform_detail, "platform"
    return verdict, detail, "ems"


def key_hint(api_key: str) -> str:
    return f"{api_key[:5]}…{api_key[-4:]}" if len(api_key) >= 12 else "lr_…"


def _read_json(path: Path) -> Optional[Dict[str, Any]]:
    try:
        value = json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None
    return value if isinstance(value, dict) else None


def _write_private_json(path: Path, value: Dict[str, Any]) -> None:
    """Write a per-user state file atomically, readable by the owner only."""
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = path.with_name(f".{path.name}.{uuid.uuid4().hex[:8]}")
    descriptor = os.open(str(temporary), os.O_WRONLY | os.O_CREAT | os.O_EXCL,
                         0o600)
    with os.fdopen(descriptor, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(value, indent=2) + "\n")
    os.replace(temporary, path)


def summarize_runtime_records(document: Dict[str, Any]) -> List[Dict[str, str]]:
    """The agent's own CBOM records merged into the report (spec 4.4)."""
    merged = document.get("agent_runtime_records")
    if isinstance(merged, dict) and isinstance(merged.get("result"), dict):
        merged = merged["result"]
    records = merged.get("records") if isinstance(merged, dict) else None
    rows: List[Dict[str, str]] = []
    for record in records if isinstance(records, list) else []:
        if not isinstance(record, dict):
            continue
        boundary = record.get("pqc_inside_fips_boundary")
        facts = [
            str(record.get("fips_certificate") or ""),
            "" if boundary is None else (
                "inside the FIPS boundary" if boundary
                else "beside the FIPS boundary"),
            "" if record.get("approved_mode") is None else (
                "approved mode on" if record.get("approved_mode")
                else "approved mode off"),
            ", ".join(record.get("algorithms") or [])
            if isinstance(record.get("algorithms"), list) else "",
        ]
        rows.append({
            "component": str(record.get("component", "")),
            "version": str(record.get("fips_module_version")
                           or record.get("agent_version")
                           or record.get("source_version") or ""),
            "library": str(record.get("library", "")),
            "sha256": str(record.get("sha256", "")),
            "facts": "; ".join(fact for fact in facts if fact),
        })
    return rows


def load_report(report_dir: Path, exclude_dirs: Sequence[str] = ()) -> Dict[str, Any]:
    """Build the page model from one qSearch report directory (spec 4.8).

    Counts, readiness, assets and findings come from the filtered run:
    findings inside earlier qSearch reports and this application's own
    output files are left out (exclude_dirs adds the reports folder)."""
    findings = _read_json(report_dir / "findings.json")
    evaluation = _read_json(report_dir / "evaluation.json")
    if findings is None or evaluation is None:
        raise RuntimeError("the qSearch report is incomplete")
    run = load_run(report_dir, exclude_dirs=exclude_dirs)
    summary = run.summary()
    blind = [b for b in evaluation.get("blind_spots", []) if isinstance(b, dict)]
    counts = {
        "total": summary["findings_total"],
        "quantum_vulnerable": summary["quantum_vulnerable"],
        "pqc_ready": summary["pqc_ready"],
        "context": summary["context"],
        "high_risk": summary["high_risk"],
        "blind_spots": len(blind),
        "assets": len(run.assets),
    }
    classified = counts["quantum_vulnerable"] + counts["pqc_ready"]
    page_findings = [{
        "algorithm": f.algorithm, "classification": f.classification,
        "risk": f.risk or "info", "asset": f.asset, "evidence": f.evidence,
        "service": f.service, "priority": f.priority, "target": f.target,
        "collector": f.collector,
    } for f in run.findings[:MAX_UI_FINDINGS]]
    # Names only in comments or documentation, listed after the real
    # findings when there is room, and never counted.
    page_findings += [{
        "algorithm": f.algorithm, "classification": "mentioned only", "risk": "info",
        "asset": f.asset, "evidence": f.evidence, "service": "comment or documentation",
        "priority": "none", "target": "", "collector": f.collector,
    } for f in run.mentions[:max(0, MAX_UI_FINDINGS - len(page_findings))]]
    by_algorithm: Dict[str, int] = {}
    for f in run.findings:
        by_algorithm[f.algorithm] = by_algorithm.get(f.algorithm, 0) + 1
    top = sorted(by_algorithm.items(), key=lambda item: (-item[1], item[0]))[:10]
    cbom = _read_json(report_dir / "cbom.cdx.json") or {}
    inventory = _read_json(report_dir / "m2302-inventory.json") or {}
    assets = _page_assets(run.assets)
    hints = [f"{f.algorithm}. {f.detail[:1].upper()}{f.detail[1:]}" for f in run.findings
             if f.algorithm.startswith("TLS (Windows Schannel): classical")][:1]
    return {
        "scan_id": run.scan_id,
        "scan_root": str(findings.get("scan_root", "")),
        "files_scanned": int(findings.get("files_scanned", 0) or 0),
        "counts": counts,
        "top_algorithms": [{"algorithm": n, "count": c} for n, c in top],
        "findings": page_findings,
        "findings_truncated": len(run.findings) > MAX_UI_FINDINGS,
        "findings_shown": min(len(run.findings), MAX_UI_FINDINGS),
        "excluded_report_findings": run.excluded_report_findings,
        "mentions": len(run.mentions),
        "generated_unix": int(findings.get("generated_unix", 0) or 0),
        "tool_version": str(findings.get("tool_version", "")),
        "evaluation": {
            "counts": counts,
            "priorities": {"P1": summary["priority_p1"], "P2": summary["priority_p2"],
                           "P3": summary["priority_p3"]},
            "readiness_percent": summary["readiness_percent"] if classified else None,
            "readiness_basis": str(evaluation.get("readiness_basis", "")),
            "rule_version": str(evaluation.get("rule_version", "")),
        },
        "assets": [{
            "name": str(a.get("name", "")),
            "asset_type": _asset_type_label(a),
            "classification": str(a.get("classification", "context")),
            "risk": str(a.get("risk", "info")),
            "priority": str(a.get("priority", "none")),
            "target": str(a.get("target", "")),
            "occurrences": int(a.get("occurrences", 0) or 0),
            "services": [str(v) for v in a.get("services", [])][:6],
            "collectors": [str(v) for v in a.get("collectors", [])],
            "locations": [str(v) for v in a.get("locations", [])][:5],
        } for a in assets[:MAX_UI_ASSETS]],
        "assets_truncated": len(assets) > MAX_UI_ASSETS,
        "hints": hints,
        "skipped": _skip_counts(report_dir),
        "blind_spots": [
            {"asset": str(b.get("asset", "")),
             "limitation": str(b.get("limitation", ""))} for b in blind],
        "runtime_records": summarize_runtime_records(findings),
        "cbom": {
            "format": str(cbom.get("bomFormat", "")),
            "spec_version": str(cbom.get("specVersion", "")),
            "components": len(cbom.get("components", []) or []),
            "serial_number": str(cbom.get("serialNumber", "")),
            # Rebuilt by Veloce Desktop: only for a qSearch before 1.4.
            "enriched": (report_dir / "cbom.qsearch.cdx.json").is_file(),
            # Written when the report was made (signers and their self-check,
            # or why it is not signed); an older report: who signed it.
            "signature": _read_json(report_dir / "signature-check.json") or signing.describe(cbom),
        },
        "m2302_entries": len(inventory.get("entries", []) or []),
        "outputs": [name for name in REPORT_FILES + EXTRA_REPORT_FILES
                    if (report_dir / name).is_file()],
        "output": str(report_dir),
    }


CNG_PREFIX = "Windows CNG algorithm: "


def _page_assets(assets: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """The qSearch page shows the algorithms registered with Windows CNG as
    one row per status; findings and the CBOM keep each one."""
    out: List[Dict[str, Any]] = []
    groups: Dict[str, Dict[str, Any]] = {}
    for a in assets:
        name = str(a.get("name", ""))
        if not name.startswith(CNG_PREFIX):
            out.append(a)
            continue
        cls = str(a.get("classification", "context"))
        group = groups.get(cls)
        if group is None:
            group = groups[cls] = dict(a, occurrences=0, locations=[], _targets=[])
            out.append(group)
        group["locations"].append(name[len(CNG_PREFIX):])
        group["occurrences"] += 1
        group["_targets"].append(str(a.get("target", "")))
        group["priority"] = min(group.get("priority", "none"), a.get("priority", "none"),
                                key=lambda p: PRIORITY_ORDER.get(p, 9))
        group["risk"] = min(group.get("risk", "info"), a.get("risk", "info"),
                            key=lambda r: RISK_ORDER.get(r, 9))
    for cls, group in groups.items():
        names = group["locations"]
        shown = ", ".join(names[:6]) + (f" and {len(names) - 6} more" if len(names) > 6 else "")
        group["name"] = f"Windows CNG: {len(names)} registered ({shown})"
        targets = sorted({t for t in group.pop("_targets") if t})
        group["target"] = targets[0] if len(targets) == 1 else (
            "per algorithm (see the CBOM)" if targets else "")
    return out


def _asset_type_label(asset: Dict[str, Any]) -> str:
    kind = asset_kind(asset)
    if kind == "policy":
        return "host setting"
    if kind == "library":
        return "library"
    return str(asset.get("asset_type", "")) or kind


def _integration_configured(target: str, values: Dict[str, Any],
                            has_secret: Optional[bool]) -> bool:
    if target == "lightrider":
        return bool(values.get("url")) and bool(has_secret)
    if target == "splunk":
        return bool(values.get("url")) and bool(has_secret)
    if target == "sentinel":
        return all(values.get(k) for k in ("tenant_id", "client_id", "ingestion_endpoint",
                                           "dcr_immutable_id")) and bool(has_secret)
    if target == "sonarqube":
        return bool(values.get("project_dir"))
    if target == "r2":
        return (bool(values.get("account_id") or values.get("endpoint")) and bool(values.get("bucket"))
                and bool(values.get("access_key_id")) and bool(has_secret))
    return bool(values.get("output_dir"))


def _local_time(unix: int) -> str:
    moment = time.localtime(unix or time.time())
    offset = time.strftime("%z", moment)
    if len(offset) == 5:
        offset = f"UTC{offset[:3]}:{offset[3:]}"
    zone = time.strftime("%Z", moment)
    return time.strftime("%Y-%m-%d %H:%M:%S", moment) + f" {zone} ({offset})".replace(" ()", "")


@contextlib.contextmanager
def _keep_awake():
    """Windows: no idle sleep while a scheduled scan runs (a computer woken
    for the scan would otherwise sleep again after about two minutes).
    Closing the lid or choosing Sleep still sleeps."""
    setter = None
    if os.name == "nt":
        try:
            import ctypes
            setter = ctypes.windll.kernel32.SetThreadExecutionState
            setter(0x80000000 | 0x00000001)  # ES_CONTINUOUS | ES_SYSTEM_REQUIRED
        except (AttributeError, OSError):
            setter = None
    try:
        yield
    finally:
        if setter is not None:
            setter(0x80000000)


def gap_text(gap: Optional[Dict[str, Any]]) -> str:
    """One line on scheduled scans that did not happen."""
    if not gap:
        return ""
    fmt = "%d %b %H:%M"
    missed = int(gap.get("missed", 1) or 1)
    why = ("the computer was off, asleep or signed out" if gap.get("background")
           else "the computer was off or Veloce was closed")
    return (f"No scan from {time.strftime(fmt, time.localtime(gap['from_unix']))} to "
            f"{time.strftime(fmt, time.localtime(gap['to_unix']))} "
            f"({missed} scheduled scan{'' if missed == 1 else 's'} missed): {why}.")


_QSEARCH_USAGE: Dict[Tuple[str, float], str] = {}


def _qsearch_supports(qsearch: Path, option: str) -> bool:
    """Whether this qSearch build lists `option` in its usage text."""
    try:
        key = (str(qsearch), qsearch.stat().st_mtime)
    except OSError:
        return False
    if key not in _QSEARCH_USAGE:
        try:
            done = subprocess.run([str(qsearch), "scan"], capture_output=True, text=True,
                                  timeout=30, check=False, **_subprocess_kwargs())
            _QSEARCH_USAGE[key] = (done.stdout or "") + (done.stderr or "")
        except (OSError, subprocess.TimeoutExpired):
            _QSEARCH_USAGE[key] = ""
    return option in _QSEARCH_USAGE[key]


_SHA256_CACHE: Dict[Tuple[str, float], str] = {}


def _file_sha256(path: Path) -> str:
    """Fingerprint of the qSearch build that ran (cached per file and time)."""
    try:
        key = (str(path), path.stat().st_mtime)
    except OSError:
        return ""
    if key not in _SHA256_CACHE:
        digest = hashlib.sha256()
        try:
            with open(path, "rb") as handle:
                for block in iter(lambda: handle.read(1 << 20), b""):
                    digest.update(block)
        except OSError:
            return ""
        _SHA256_CACHE[key] = digest.hexdigest()
    return _SHA256_CACHE[key]


def _skip_counts(report_dir: Path) -> Dict[str, Any]:
    """What qSearch skipped, from its run log (0 for an older qSearch)."""
    counts: Dict[str, Any] = {"veloce": 0, "reports": 0, "chosen": 0, "report_files": 0,
                              "veloce_paths": []}
    names = {"skipped_veloce_folders": "veloce", "skipped_report_folders": "reports",
             "skipped_chosen_folders": "chosen", "skipped_report_files": "report_files"}
    try:
        for line in (report_dir / "qsearch-run.log").read_text(encoding="utf-8", errors="replace").splitlines():
            key, _, value = line.partition(":")
            key, value = key.strip(), value.strip()
            if key in names and value.isdigit():
                counts[names[key]] = int(value)
            elif key == "skipped_veloce_folder" and value:
                counts["veloce_paths"].append(value)
    except OSError:
        pass
    return counts


def _modern_cbom(cbom: Dict[str, Any]) -> bool:
    """A CBOM from qSearch 1.4 or later: serial number, bom-ref on every
    component (the CycloneDX 1.6 interoperability rules)."""
    components = cbom.get("components")
    return (cbom.get("specVersion") == "1.6" and bool(cbom.get("serialNumber"))
            and isinstance(components, list) and bool(components)
            and all(isinstance(c, dict) and c.get("bom-ref") for c in components))


def _append_findings(path: Path, extra: List[Dict[str, Any]]) -> None:
    if not extra:
        return
    doc = json.loads(path.read_text(encoding="utf-8"))
    doc["findings"] = list(doc.get("findings", [])) + extra
    path.write_text(json.dumps(doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def _tls_auth_post_quantum(r: Dict[str, Any]) -> Optional[bool]:
    """Whether the server proves who it is with a post-quantum signature:
    True or False when known, None when it was not checked."""
    handshake = (r.get("pqc_tls") or {}).get("handshake") or {}
    if handshake.get("connected") and handshake.get("auth_post_quantum") is not None:
        return bool(handshake["auth_post_quantum"])
    key = str(r.get("certificate_key") or "")
    if key.startswith(("RSA", "EC", "DSA", "Ed")):
        return False  # a classical certificate key cannot sign post-quantum
    return None


def tls_summary_text(results: Sequence[Dict[str, Any]]) -> str:
    """The TLS lines of scan-summary.txt. READY only when both the key
    exchange and the server's signature are post-quantum, so a server with
    ML-KEM but a classical certificate is never reported as ready."""
    if not results:
        return ""
    lines = ["", "External TLS check (post-quantum key exchange and authentication)"]
    for r in results:
        if not r.get("ok"):
            lines.append(f"  {r['endpoint']}: not checked ({r.get('error')})")
            continue
        kex_pq = bool(r.get("post_quantum"))
        auth_pq = _tls_auth_post_quantum(r)
        if kex_pq and auth_pq:
            verdict = "READY"
        elif kex_pq and auth_pq is False:
            verdict = "PARTLY READY (key exchange only)"
        elif kex_pq:
            verdict = "KEY EXCHANGE READY (authentication not checked)"
        else:
            verdict = "NOT READY"
        pqc = r.get("pqc_tls") or {}
        handshake = pqc.get("handshake") or {}
        parts = [str(r.get("tls_version") or "TLS"),
                 f"key exchange {r.get('group') or 'classical'} "
                 f"({'post-quantum' if kex_pq else 'classical'})"]
        signature = handshake.get("signature") if handshake.get("connected") else None
        if signature:
            parts.append(f"signs with {signature} ({'post-quantum' if auth_pq else 'classical'})")
        elif r.get("certificate_key"):
            parts.append(f"certificate key {r['certificate_key']}")
        if handshake.get("connected") and handshake.get("verified") is not None:
            parts.append("chain trusted" if handshake["verified"] else
                         f"chain not trusted ({handshake.get('verify_message') or 'not verified'})")
        policy = pqc.get("policy") or {}
        if "pass" in policy:
            parts.append(f"{pqc.get('profile') or 'policy'}: {'pass' if policy['pass'] else 'fail'}")
        lines.append(f"  {r['endpoint']}: {verdict} - " + ", ".join(parts))
    return "\n".join(lines) + "\n"


def network_summary_text(network: Dict[str, Any]) -> str:
    """The network discovery lines of scan-summary.txt."""
    lines: List[str] = []
    scan = network.get("range")
    if scan:
        services = [r for r in scan.get("services", []) if r.get("ok")]
        lines += ["", f"Network range scan ({_local_time(scan.get('finished_unix') or 0)})",
                  f"  Scanned:  {scan.get('targets')} on ports {', '.join(str(p) for p in scan.get('ports', []))}"
                  f" ({scan.get('probes')} checks{', stopped early' if scan.get('stopped') else ''})",
                  f"  Found:    {sum(r['protocol'] == 'tls' for r in services)} TLS and "
                  f"{sum(r['protocol'] == 'ssh' for r in services)} SSH services"]
        for r in services[:40]:
            if r["protocol"] == "tls":
                group = r.get("group")
                kex = (f"{group} (post-quantum)" if r.get("post_quantum") else
                       f"{group} (classical)" if group else "classical")
                cert = f", certificate {r['certificate_key']}" if r.get("certificate_key") else ""
                lines.append(f"  {r['endpoint']}: {r.get('tls_version') or 'TLS'}, key exchange {kex}{cert}")
            else:
                pq = "post-quantum offered" if r.get("post_quantum") else "no post-quantum key exchange"
                banner = f" ({r['banner']})" if r.get("banner") else ""
                lines.append(f"  {r['endpoint']}: SSH{banner}, {pq}; "
                             f"agrees {r.get('agreed_kex') or 'unknown'}")
        if len(services) > 40:
            lines.append(f"  … {len(services) - 40} more in network-discovery.json")
    traffic = network.get("traffic")
    if traffic:
        servers = traffic.get("servers", [])
        sites: Dict[str, Dict[str, Any]] = {}
        for sv in servers:
            site = sv.get("site") or sv.get("name") or sv["server_ip"]
            entry = sites.setdefault(site, {"servers": 0, "connections": 0, "agreed": {}, "yours": False})
            entry["servers"] += 1
            entry["connections"] += sv["connections"]
            entry["yours"] = entry["yours"] or bool(sv.get("yours"))
            for k, v in sv.get("agreed", {}).items():
                entry["agreed"][k] = entry["agreed"].get(k, 0) + v
        yours = sum(1 for e in sites.values() if e["yours"])
        lines += ["", f"Network traffic ({traffic.get('source')}, {_local_time(int(traffic.get('captured_unix') or 0))}"
                  + (f", {traffic['seconds']} s" if traffic.get("seconds") else "") + ")",
                  f"  Read:     {traffic.get('packets', 0):,} packets, {traffic.get('connections', 0)} TLS, QUIC or SSH "
                  f"handshakes, {len(servers)} servers on {len(sites)} sites. Only handshakes were read; no packets were kept.",
                  f"  Counted:  {yours} of your organization's sites (its domains and networks, and private addresses) "
                  f"and this computer's own client offers. The {len(sites) - yours} external sites are listed for the "
                  "inventory and not counted as risk or readiness (CISA's inventory covers systems operated by or "
                  "on behalf of the agency). Sites are grouped by registrable domain (Public Suffix List)."]
        if traffic.get("note"):
            lines.append(f"  Capture:  {traffic['note']}")
        ordered = sorted(sites.items(), key=lambda kv: (not kv[1]["yours"], -kv[1]["connections"], kv[0]))
        for site, e in ordered[:40]:
            agreed = ", ".join(f"{k} x{v}" for k, v in sorted(e["agreed"].items(), key=lambda kv: -kv[1])) or "not seen"
            n, c = e["servers"], e["connections"]
            lines.append(f"  {site} ({'yours' if e['yours'] else 'external'}): {n} server{'s' if n != 1 else ''}, "
                         f"{c} connection{'s' if c != 1 else ''}, agreed {agreed}")
        if len(ordered) > 40:
            lines.append(f"  … {len(ordered) - 40} more sites in network-discovery.json")
        for cl in traffic.get("classical_clients", [])[:10]:
            lines.append(f"  Client {cl['client_ip']}: offered only classical groups in "
                         f"{cl['classical_only']} of {cl['connections']} TLS connections")
    return ("\n".join(lines) + "\n") if lines else ""


def signature_text(signature: Optional[Dict[str, Any]]) -> str:
    """One line on the CBOM signature."""
    if not signature:
        return ""
    if not signature.get("signed"):
        return f"Not signed: {signature.get('reason') or 'no signing key'}"
    keys = ", ".join(f"{s.get('algorithm')} key {s.get('key_id')}" for s in signature.get("signers", []))
    return f"Signed by this computer: {keys}"


def scan_summary_text(run: Run, diff: Dict[str, Any], trigger: str,
                      folder: str, skipped: Sequence[str] = (), cbom_rebuilt: bool = False,
                      signature: Optional[Dict[str, Any]] = None) -> str:
    """scan-summary.txt: the dated, human-readable front page of a report."""
    s = run.summary()
    lines = [
        "Veloce qSearch scan report",
        "Lightrider Inc | Veloce PQC SDK",
        "",
        f"Date and time:    {_local_time(run.generated_unix)}",
        f"UTC:              {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(run.generated_unix))}",
        f"Computer:         {run.host}",
        f"Scan ID:          {run.scan_id}",
        f"Started by:       {TRIGGER_LABELS.get(trigger, trigger)}",
        f"Report folder:    {folder}",
        f"Scope:            {run.scan_root}",
        f"Files scanned:    {run.files_scanned}",
        "",
        f"Findings:         {s['findings_total']}",
        f"Quantum-vulnerable: {s['quantum_vulnerable']} (high risk {s['high_risk']})",
        f"PQC-ready:        {s['pqc_ready']}",
        f"Quantum-safe:     {s.get('quantum_safe', 0)} (AES, SHA-2, SHA-3, HMAC, key derivation; listed, not counted as risk)",
        f"Only mentioned:   {s.get('mentions', 0)} (comments, docs, messages, test names; not counted)",
        f"PQC readiness:    {s['readiness_percent']}% (PQC-ready of quantum-vulnerable plus PQC-ready)",
        f"Migration priority: P1 {s['priority_p1']} | P2 {s['priority_p2']} | P3 {s['priority_p3']}",
    ]
    if run.excluded_report_findings:
        lines.append(f"Not counted:      {run.excluded_report_findings} findings inside earlier "
                     "qSearch reports and Veloce output files")
    if skipped:
        lines.append("Folders not found: " + ", ".join(skipped))
    lines += ["", "Changes since the previous scan"]
    if diff.get("baseline"):
        lines.append("  First scan on this computer: stored as the baseline.")
    else:
        lines += [
            f"  Previous scan:  {diff.get('previous_scan_id')}",
            f"  New findings:   {diff.get('new_findings', 0)}",
            f"  Resolved:       {diff.get('resolved_findings', 0)}",
            f"  Readiness:      {diff.get('readiness_delta', 0):+d} points",
        ]
        if diff.get("gap"):
            lines.append("  " + gap_text(diff["gap"]))
        if diff.get("new_algorithms"):
            lines.append("  New algorithms: " + ", ".join(diff["new_algorithms"]))
        if diff.get("removed_algorithms"):
            lines.append("  No longer seen: " + ", ".join(diff["removed_algorithms"]))
        for item in diff.get("new", [])[:20]:
            where = f"{item.get('location')}:{item.get('line')}" if item.get("line") else item.get("location")
            lines.append(f"    + [{item.get('priority')}] {item.get('algorithm')}  {where}")
    lines += [
        "",
        "Files",
        "  scan-summary.txt        this page",
        "  cbom.cdx.json           CycloneDX 1.6 CBOM"
        + (" (rebuilt by Veloce Desktop from the findings)" if cbom_rebuilt else " (written by qSearch)")
        + (", signed" if (signature or {}).get("signed") else ""),
    ] + (["  cbom.qsearch.cdx.json   the CBOM as this older qSearch wrote it"] if cbom_rebuilt else []) + (
        ["  signature-check.json    who signed the CBOM, and the check after signing"] if signature else []) + [
        "  changes.json            changes since the previous scan",
        "  findings.json           every finding (canonical)",
        "  m2302-inventory.json/.csv  OMB M-23-02 inventory items",
        "  evaluation.json, findings.csv, workbook-*.csv, executive-summary.txt, qsearch-run.log",
        "",
    ]
    if signature:
        lines[-1:-1] = ["", "CBOM signature", "  " + signature_text(signature)]
        if signature.get("signed"):
            lines[-1:-1] = ["  Check a copy: veloce_desktop.py --verify-cbom cbom.cdx.json "
                            "(or python signing.py cbom.cdx.json)"]
    return "\n".join(lines)


def _wait_for_scan(proc: "subprocess.Popen", stop_requested) -> Tuple[str, str]:
    """Wait for qSearch; after Stop scan, wait for the process only (a helper
    it started may hold its output open) and kill it if it does not end."""
    stop_seen: Optional[float] = None
    while True:
        try:
            return proc.communicate(timeout=1)
        except subprocess.TimeoutExpired:
            pass
        if not stop_requested():
            continue
        stop_seen = stop_seen or time.time()
        if proc.poll() is None and time.time() - stop_seen > 5:
            proc.kill()
        if proc.poll() is not None:
            for stream in (proc.stdout, proc.stderr):
                try:
                    if stream:
                        stream.close()
                except OSError:
                    pass
            return "", ""


class ScanStopped(RuntimeError):
    """Stop scan was pressed while this scan ran."""


class _ScanLog:
    """Append-only log of scheduled runs (no window to show errors in)."""

    def __init__(self, path: Path):
        self.path = path

    def write(self, message: str) -> None:
        try:
            self.path.parent.mkdir(parents=True, exist_ok=True)
            if self.path.is_file() and self.path.stat().st_size > 2 * 1024 * 1024:
                os.replace(self.path, self.path.with_suffix(".log.1"))
            with self.path.open("a", encoding="utf-8") as handle:
                handle.write(f"{time.strftime('%Y-%m-%d %H:%M:%S')} {message}\n")
        except OSError:
            pass


class DesktopService:
    def __init__(self, token: str):
        self.token = token
        self.server: Optional[ThreadingHTTPServer] = None
        self._bootstrap_attempted = False
        # Held while the packaged agent is started and awaited, so a status
        # request that arrives during the launch start waits for its result.
        self._bootstrap_lock = threading.Lock()
        self.state_lock = threading.RLock()
        self.discovery: Dict[str, Any] = {
            "state": "idle", "trigger": "", "started_at": None,
            "completed_at": None, "error": None, "skipped_folders": []}
        self.discovery_result: Optional[Dict[str, Any]] = None
        self._cache_loaded = False
        self._rescan_pending = False
        self._scheduler: Optional[threading.Thread] = None
        self._scheduler_stop = threading.Event()
        self._license_check_running = False
        # "Migrate" deliveries started from the page; status file writes.
        self.delivery_job: Dict[str, Any] = {"state": "idle"}
        # The running qSearch process of this application, for Stop scan.
        self._scan_proc: Optional[subprocess.Popen] = None
        self._stop_requested = False
        self._status_lock = threading.Lock()
        # Key exchange (spec 6.4): the pending key pair of this computer when
        # it acts as initiator. The handle stays in this process.
        self._kex_lock = threading.Lock()
        self._kex_offer: Optional[Dict[str, Any]] = None
        # Network discovery: one range scan, capture or capture analysis at a time.
        self._network_lock = threading.Lock()
        self._network_job: Dict[str, Any] = {"state": "idle"}
        self._network_stop = threading.Event()

    def _release_manifest(self) -> Optional[Dict[str, Any]]:
        candidates = [
            _bundle_root() / "release-manifest.json",
            _executable_dir() / "release-manifest.json",
            _executable_dir().parent / "Resources" / "release-manifest.json",
        ]
        for path in candidates:
            try:
                value = json.loads(path.read_text(encoding="utf-8"))
            except (OSError, json.JSONDecodeError):
                continue
            if isinstance(value, dict):
                return value
        return None

    def platform_info(self) -> Dict[str, Any]:
        manifest = self._release_manifest() or {}
        return {
            "app_version": APP_VERSION,
            "platform": platform.system(),
            "platform_release": platform.release(),
            "machine": platform.machine(),
            "qsearch_available": find_tool("qsearch", "VELOCE_QSEARCH") is not None,
            "veloce_cli_available": find_tool("veloce", "VELOCE_CLI") is not None,
            "release_mode": manifest.get("mode", "development"),
        }

    # ------------------------------------------------ Lightrider API key

    def _license_path(self) -> Path:
        return _user_state_dir() / "license.json"

    def _settings_path(self) -> Path:
        return _user_state_dir() / "desktop.json"

    def license_status(self) -> Dict[str, Any]:
        """State of the stored key. The key itself is never returned."""
        record = _read_json(self._license_path()) or {}
        api_key = str(record.get("api_key", ""))
        status: Dict[str, Any] = {
            "state": "missing", "qsearch_enabled": False, "key_hint": "",
            "validated_unix": 0, "checked_unix": 0, "grace_ends_unix": 0,
            "endpoint": urlparse(_ems_endpoint()).netloc,
            "message": "Enter a Lightrider API key to enable qSearch.",
        }
        if not api_key:
            return status
        validated = int(record.get("validated_unix", 0) or 0)
        status.update({
            "key_hint": key_hint(api_key),
            "validated_unix": validated,
            "checked_unix": int(record.get("checked_unix", 0) or 0),
            "grace_ends_unix": validated + LICENSE_GRACE_SECONDS,
        })
        age = time.time() - validated
        if record.get("state") != "active" or validated <= 0:
            status.update({"state": "invalid", "message": str(
                record.get("detail") or "The API key was refused.")})
        elif age <= LICENSE_RECHECK_SECONDS + LICENSE_RETRY_SECONDS:
            status.update({"state": "active", "qsearch_enabled": True,
                           "message": "API key active."})
        elif age <= LICENSE_GRACE_SECONDS:
            status.update({
                "state": "grace", "qsearch_enabled": True,
                "message": "API key active. The Lightrider EMS has not been "
                           "reachable since the last check."})
        else:
            status.update({
                "state": "expired",
                "message": "The API key could not be re-checked within the "
                           "offline period. Connect to the Lightrider EMS "
                           "and check again."})
        return status

    def activate_license(self, api_key: str) -> Dict[str, Any]:
        api_key = api_key.strip()
        if not API_KEY_PATTERN.fullmatch(api_key):
            raise ValueError("A Lightrider API key starts with lr_ and has "
                             "no spaces.")
        verdict, detail, service = verify_lightrider_key(api_key)
        if verdict == "unreachable":
            raise RuntimeError(f"{detail[:1].upper()}{detail[1:]}. "
                               "The key was not stored.")
        if verdict == "invalid":
            raise ValueError("Lightrider does not recognize this API key "
                             "(checked with the platform and the EMS). "
                             "The key was not stored.")
        now = int(time.time())
        _write_private_json(self._license_path(), {
            "api_key": api_key, "state": "active", "detail": detail,
            "service": service,
            "endpoint": (_platform_endpoint() if service == "platform"
                         else _ems_endpoint()),
            "validated_unix": now, "checked_unix": now})
        status = self.license_status()
        self.maybe_auto_discover("activation")
        return status

    def remove_license(self) -> Dict[str, Any]:
        try:
            self._license_path().unlink()
        except FileNotFoundError:
            pass
        return self.license_status()

    def refresh_license(self, force: bool = False) -> Dict[str, Any]:
        """Re-check the stored key when a check is due (or on request)."""
        path = self._license_path()
        record = _read_json(path) or {}
        api_key = str(record.get("api_key", ""))
        if not api_key:
            return self.license_status()
        now = int(time.time())
        validated = int(record.get("validated_unix", 0) or 0)
        checked = int(record.get("checked_unix", 0) or 0)
        due = (now - validated >= LICENSE_RECHECK_SECONDS
               and now - checked >= LICENSE_RETRY_SECONDS)
        if not (force or due):
            return self.license_status()
        verdict, detail, _ = verify_lightrider_key(
            api_key, str(record.get("service") or "ems"))
        record["checked_unix"] = now
        if verdict == "valid":
            record.update({"state": "active", "validated_unix": now,
                           "detail": detail})
        elif verdict == "invalid":
            record.update({"state": "invalid", "detail": detail})
        # unreachable: the last verdict stands for the offline period.
        _write_private_json(path, record)
        return self.license_status()

    def _refresh_license_async(self) -> None:
        with self.state_lock:
            if self._license_check_running:
                return
            self._license_check_running = True

        def worker() -> None:
            try:
                self.refresh_license()
            except Exception:  # background boundary; status keeps last verdict
                pass
            finally:
                self._license_check_running = False

        threading.Thread(target=worker, daemon=True,
                         name="license-check").start()

    def _platform_api_key(self) -> str:
        """The activated Light Rider Cloud key (lr_live_/lr_test_), for the
        PQC platform; empty for an EMS key or none. VELOCE_LIGHTRIDER_API_KEY
        overrides it, for testing against a local or dev platform with an
        lr_test_ key from that environment's Light Rider Cloud."""
        override = os.environ.get("VELOCE_LIGHTRIDER_API_KEY", "").strip()
        if override:
            return override
        if not self.license_status()["qsearch_enabled"]:
            return ""
        key = str((_read_json(self._license_path()) or {}).get("api_key", ""))
        return key if key.startswith(PLATFORM_KEY_PREFIXES) else ""

    def _active_api_key(self) -> str:
        if not self.license_status()["qsearch_enabled"]:
            return ""
        record = _read_json(self._license_path()) or {}
        # The agent's cloud entropy requests go to the EMS, which does not
        # know platform account keys.
        if record.get("service") == "platform":
            return ""
        return str(record.get("api_key", ""))

    # --------------------------------------------- automatic discovery

    def report_root(self) -> Path:
        configured = os.environ.get("VELOCE_REPORT_DIR")
        if configured:
            return Path(configured).expanduser()
        return Path.home() / "Documents" / "Veloce Reports"

    def automatic_report_dir(self) -> Path:
        """The single report folder earlier versions rewrote on every run."""
        return self.report_root() / "automatic"

    # ------------------------------------------------------ CBOM signing

    def _key_store(self):
        """This computer's CBOM signing keys: Windows key storage (tests set
        key_store_factory)."""
        factory = getattr(self, "key_store_factory", None)
        if factory is not None:
            return factory()
        return signing.WindowsKeyStore() if os.name == "nt" else None

    def _sign_cbom(self, cbom: Dict[str, Any]) -> Tuple[Dict[str, Any], Dict[str, Any]]:
        """Sign with ML-DSA-65 and ECDSA P-256 (JSF); verify the result before
        it is published. A CBOM that cannot be signed is kept unsigned with
        the reason: the scan never fails for it."""
        if os.environ.get("VELOCE_CBOM_SIGNING") == "0" and getattr(self, "key_store_factory", None) is None:
            return cbom, {"signed": False, "reason": "signing turned off (VELOCE_CBOM_SIGNING=0)"}
        store = self._key_store()
        if store is None:
            return cbom, {"signed": False, "reason": "CBOM signing uses Windows key storage, "
                                                    "not available on this system"}
        try:
            loaded = store.load()
            if not loaded.keys:
                return cbom, {"signed": False, "reason": "; ".join(loaded.problems) or "no signing key"}
            signed = signing.sign_cbom(cbom, loaded.keys)
        except Exception as exc:  # key storage boundary: the scan goes on unsigned
            return cbom, {"signed": False, "reason": f"signing failed: {exc}"}
        finally:
            store.close()
        checks = signing.verify_cbom(signed)
        if any(c.valid is False for c in checks):
            bad = "; ".join(f"{c.name}: {c.detail}" for c in checks if c.valid is False)
            return cbom, {"signed": False, "reason": f"the signature did not verify, CBOM left unsigned ({bad})"}
        return signed, {
            "signed": True,
            "format": "JSF (CycloneDX 1.6 signature), RFC 8785 canonical JSON",
            "signers": [c.to_dict() for c in checks],
            "key_store": loaded.keys[0].store,
            "problems": loaded.problems,
            "checked_unix": int(time.time()),
        }

    def _reports_index_path(self) -> Path:
        return _user_state_dir() / "reports.json"

    def _scan_state_path(self) -> Path:
        return _user_state_dir() / "scan-state.json"

    @staticmethod
    def _sleep(seconds: float) -> None:
        time.sleep(seconds)

    def _scan_lock(self) -> RunLock:
        return RunLock(_user_state_dir() / "scan.lock", max_age_s=SCAN_LOCK_MAX_AGE)

    def _scan_proc_path(self) -> Path:
        return _user_state_dir() / "scan.proc"

    def _background_scan_running(self) -> bool:
        """Another process (the scheduled run) is scanning right now. A lock
        left by a scan that was killed is cleared here."""
        lock = _user_state_dir() / "scan.lock"
        try:
            age = time.time() - lock.stat().st_mtime
        except OSError:
            return False
        owner = lock_owner(lock)
        if owner == os.getpid():
            return False  # this application's own scan: shown by its own state
        if age < SCAN_LOCK_MAX_AGE and ((owner and pid_alive(owner)) or (not owner and age < 30)):
            return True
        self._clear_stale_scan()
        return False

    def _clear_stale_scan(self) -> None:
        """Remove what a killed scan left: an orphaned qSearch, the lock."""
        child = lock_owner(self._scan_proc_path())
        if child and child != os.getpid():
            terminate_pid(child)
        for path in (self._scan_proc_path(), _user_state_dir() / "scan.lock"):
            try:
                path.unlink()
            except OSError:
                pass

    def stop_discovery(self) -> Dict[str, Any]:
        """Stop scan: the scan this application runs, or a scheduled run."""
        with self.state_lock:
            proc = self._scan_proc
            running_here = self.discovery["state"] == "running"
            if running_here:
                self._stop_requested = True
        if proc is not None:
            try:
                proc.terminate()
            except OSError:
                pass
            return {"stopped": "scan"}
        if running_here:
            return {"stopped": "scan"}  # between qSearch and publishing; stops there
        if self._background_scan_running():
            owner = lock_owner(_user_state_dir() / "scan.lock")
            if owner and owner != os.getpid():
                terminate_pid(owner)
            self._clear_stale_scan()
            self._record_attempt("stopped")
            return {"stopped": "background"}
        self._clear_stale_scan()
        return {"stopped": None}

    def _record_attempt(self, outcome: str, error: Optional[str] = None,
                        trigger: Optional[str] = None) -> None:
        """A run that did not complete still counts for the schedule, so a
        stopped or failing scan is not restarted at once."""
        state = self._scan_state()
        state.update({"last_attempt_unix": int(time.time()), "last_outcome": outcome,
                      "last_error": error})
        if trigger:
            state["last_trigger"] = trigger
        try:
            _write_private_json(self._scan_state_path(), state)
        except OSError:
            pass

    def _schedule_base(self) -> int:
        """What the schedule counts from: the latest report's own time (a
        scan due 24 hours after the report it made), or a later failed or
        stopped attempt; a newer run not yet shown counts by its end."""
        state = self._scan_state()
        with self.state_lock:
            generated = int((self.discovery_result or {}).get("generated_unix") or 0)
            completed = int(self.discovery.get("completed_at") or 0)
        finished = max(int(state.get("last_completed_unix", 0) or 0), completed)
        base = generated if generated and finished <= generated + 600 else finished
        return max(base, int(state.get("last_attempt_unix", 0) or 0))

    def _last_run_unix(self) -> int:
        """When the last scan ended: a finished, failed or stopped run of this
        process or of the background task."""
        state = self._scan_state()
        with self.state_lock:
            completed = int(self.discovery.get("completed_at") or 0)
        return max(int(state.get("last_completed_unix", 0) or 0),
                   int(state.get("last_attempt_unix", 0) or 0), completed)

    def _history(self) -> History:
        return History(_user_state_dir() / "history", retention=HISTORY_RUNS)

    def _scan_state(self) -> Dict[str, Any]:
        return _read_json(self._scan_state_path()) or {}

    def latest_report_dir(self) -> Optional[Path]:
        """Newest dated report this application wrote; else the old folder."""
        index = _read_json(self._reports_index_path()) or {}
        for entry in reversed(index.get("reports", [])):
            path = Path(str(entry.get("path", "")))
            if (path / "qsearch-run.log").is_file():
                return path
        legacy = self.automatic_report_dir()
        return legacy if (legacy / "qsearch-run.log").is_file() else None

    def _report_excludes(self) -> List[str]:
        # Skipped folders too: a qSearch before --skip still scans them.
        return [str(self.report_root()), str(_user_state_dir())] + self.skip_folders()

    def skip_folders(self) -> List[str]:
        settings = _read_json(self._settings_path()) or {}
        folders = settings.get("skip_folders", [])
        return [str(f) for f in folders if isinstance(f, str)][:MAX_WATCH_FOLDERS]

    def set_skip_folder(self, action: str, path_value: str) -> List[str]:
        """Folders inside the scan scope that qSearch does not scan (other
        copies of a project, test data, the client's own tools)."""
        folders = self.skip_folders()
        if action == "add":
            target = Path(path_value).expanduser()
            if not path_value.strip() or not target.is_dir():
                raise ValueError("Choose an existing folder to skip")
            resolved = str(target.resolve())
            if resolved not in folders:
                if len(folders) >= MAX_WATCH_FOLDERS:
                    raise ValueError(f"At most {MAX_WATCH_FOLDERS} folders can be skipped")
                folders.append(resolved)
        elif action == "remove":
            folders = [f for f in folders if f != path_value]
        else:
            raise ValueError("action must be add or remove")
        settings = _read_json(self._settings_path()) or {}
        settings["skip_folders"] = folders
        _write_private_json(self._settings_path(), settings)
        self.maybe_auto_discover("folders")
        return folders

    def watch_folders(self) -> List[str]:
        settings = _read_json(self._settings_path()) or {}
        folders = settings.get("watch_folders", [])
        return [str(f) for f in folders if isinstance(f, str)][:MAX_WATCH_FOLDERS]

    def set_watch_folder(self, action: str, path_value: str) -> List[str]:
        folders = self.watch_folders()
        if action == "add":
            target = Path(path_value).expanduser()
            if not path_value.strip() or not target.is_dir():
                raise ValueError("Choose an existing folder to watch")
            resolved = str(target.resolve())
            if resolved not in folders:
                if len(folders) >= MAX_WATCH_FOLDERS:
                    raise ValueError(
                        f"At most {MAX_WATCH_FOLDERS} folders can be watched")
                folders.append(resolved)
        elif action == "remove":
            folders = [f for f in folders if f != path_value]
        else:
            raise ValueError("action must be add or remove")
        settings = _read_json(self._settings_path()) or {}
        settings["watch_folders"] = folders
        _write_private_json(self._settings_path(), settings)
        self.maybe_auto_discover("folders")
        return folders

    # ------------------------------------------- external TLS check

    def _tls_last_path(self) -> Path:
        return _user_state_dir() / "tls-check.json"

    def tls_endpoints(self) -> List[str]:
        settings = _read_json(self._settings_path()) or {}
        endpoints = settings.get("tls_endpoints", [])
        return [str(e) for e in endpoints if isinstance(e, str)][:tlsprobe.MAX_ENDPOINTS]

    def set_tls_endpoint(self, action: str, value: str) -> Dict[str, Any]:
        endpoints = self.tls_endpoints()
        if action == "add":
            added = []
            for part in re.split(r"[\s,;]+", value or ""):
                if not part:
                    continue
                label = tlsprobe.endpoint_label(*tlsprobe.parse_endpoint(part))
                if label not in endpoints and label not in added:
                    added.append(label)
            if not added:
                raise ValueError("Enter a host name, for example www.example.com")
            if len(endpoints) + len(added) > tlsprobe.MAX_ENDPOINTS:
                raise ValueError(f"At most {tlsprobe.MAX_ENDPOINTS} endpoints can be checked")
            endpoints += added
        elif action == "remove":
            endpoints = [e for e in endpoints if e != value]
        else:
            raise ValueError("action must be add or remove")
        settings = _read_json(self._settings_path()) or {}
        settings["tls_endpoints"] = endpoints
        _write_private_json(self._settings_path(), settings)
        return self.tls_state()

    def tls_trust(self) -> Dict[str, Any]:
        """The post-quantum TLS check's settings: the CA file that chains are
        verified against (empty: the system store) and the policy profile."""
        settings = _read_json(self._settings_path()) or {}
        profile = settings.get("tls_profile")
        return {"ca_file": str(settings.get("tls_ca_file") or ""),
                "profile": profile if profile in pqctls.PROFILES else pqctls.DEFAULT_PROFILE}

    def set_tls_trust(self, ca_file: Optional[str] = None, profile: Optional[str] = None) -> Dict[str, Any]:
        settings = _read_json(self._settings_path()) or {}
        if ca_file is not None:
            ca_file = ca_file.strip().strip('"')
            if ca_file and not Path(ca_file).expanduser().is_file():
                raise ValueError(f"CA file not found: {ca_file}")
            settings["tls_ca_file"] = str(Path(ca_file).expanduser()) if ca_file else ""
        if profile is not None:
            if profile not in pqctls.PROFILES:
                raise ValueError("profile must be one of: " + ", ".join(pqctls.PROFILES))
            settings["tls_profile"] = profile
        _write_private_json(self._settings_path(), settings)
        return self.tls_state()

    def tls_state(self) -> Dict[str, Any]:
        last = _read_json(self._tls_last_path()) or {}
        results = {r.get("endpoint"): r for r in last.get("results", []) if isinstance(r, dict)}
        endpoints = self.tls_endpoints()
        trust = self.tls_trust()
        tool = pqctls.find_openssl() if os.environ.get("VELOCE_PQC_TLS", "1") != "0" else \
            {"path": None, "reason": "turned off (VELOCE_PQC_TLS=0)"}
        return {
            "endpoints": [dict(results.get(e) or {}, endpoint=e) for e in endpoints],
            "checked_unix": last.get("checked_unix"),
            "ca_file": trust["ca_file"],
            "profile": trust["profile"],
            "profiles": {k: v["name"] for k, v in pqctls.PROFILES.items()},
            "pqc_tool": {"available": bool(tool.get("path")), "openssl": tool.get("version"),
                         "reason": tool.get("reason")},
        }

    def run_tls_check(self, endpoints: Optional[List[str]] = None) -> List[Dict[str, Any]]:
        endpoints = self.tls_endpoints() if endpoints is None else endpoints
        trust = self.tls_trust()
        results = tlsprobe.probe_all(endpoints, ca_file=trust["ca_file"] or None, profile=trust["profile"])
        if results:
            _write_private_json(self._tls_last_path(),
                                {"checked_unix": int(time.time()), "results": results})
        return results

    def check_tls_now(self) -> Dict[str, Any]:
        if not self.tls_endpoints():
            raise ValueError("Add a host name to check first")
        self.run_tls_check()
        return self.tls_state()

    # ------------------------------------------------- network discovery
    # Active: TLS and SSH servers in address ranges (netscan). Passive: the
    # handshakes in live traffic or a capture file (netcapture). The latest
    # results of each go into every scan's report and CBOM until cleared.

    def _network_path(self) -> Path:
        return _user_state_dir() / "network.json"

    def network_settings(self) -> Dict[str, Any]:
        settings = _read_json(self._settings_path()) or {}
        stored = settings.get("network") if isinstance(settings.get("network"), dict) else {}
        return {"targets": str(stored.get("targets") or ""),
                "ports": str(stored.get("ports") or ", ".join(str(p) for p in netscan.DEFAULT_PORTS)),
                "with_scan": bool(stored.get("with_scan", False)),
                "own": str(stored.get("own") or "")}

    def set_network_settings(self, targets: Optional[str] = None, ports: Optional[str] = None,
                             with_scan: Optional[bool] = None, own: Optional[str] = None) -> Dict[str, Any]:
        current = self.network_settings()
        if own is not None:
            own = " ".join(str(own).replace(",", " ").split())
            netcapture.parse_own(own)                   # raises ValueError with a plain reason
            current["own"] = ", ".join(own.split())
        if targets is not None:
            targets = " ".join(str(targets).split())
            if targets:
                netscan.parse_targets(targets)          # raises ValueError with a plain reason
            current["targets"] = targets
        if ports is not None:
            current["ports"] = ", ".join(str(p) for p in netscan.parse_ports(str(ports)))
        if with_scan is not None:
            if not isinstance(with_scan, bool):
                raise ValueError("with_scan must be true or false")
            current["with_scan"] = with_scan
        settings = _read_json(self._settings_path()) or {}
        settings["network"] = current
        _write_private_json(self._settings_path(), settings)
        return self.network_state()

    def _network_results(self) -> Dict[str, Any]:
        stored = _read_json(self._network_path())
        return stored if isinstance(stored, dict) else {}

    def _save_network_results(self, key: str, value: Optional[Dict[str, Any]]) -> None:
        with self._network_lock:
            stored = self._network_results()
            if value is None:
                stored.pop(key, None)
            else:
                stored[key] = value
            _write_private_json(self._network_path(), stored)

    def network_capture_support(self) -> Dict[str, Any]:
        system = platform.system()
        if system == "Windows":
            ok = bool(shutil.which("pktmon"))
            return {"live": ok, "tool": "the Windows packet monitor (pktmon)",
                    "note": "Asks for administrator approval." if ok else
                            "pktmon needs Windows 10 version 2004 or later. Open a Wireshark capture instead."}
        if system == "Linux":
            root = hasattr(os, "geteuid") and os.geteuid() == 0
            return {"live": root, "tool": "a raw network socket",
                    "note": "Captures on every interface." if root else
                            "Live capture needs Veloce to run as root. Open a tcpdump or Wireshark capture instead."}
        return {"live": False, "tool": "", "note": "Open a tcpdump or Wireshark capture file."}

    def _own_matcher(self) -> Callable[[Dict[str, Any]], bool]:
        domains, networks = netcapture.parse_own(self.network_settings()["own"])
        return lambda server: netcapture.is_own(server, domains, networks)

    def _decorate_traffic(self, traffic: Optional[Dict[str, Any]]) -> Optional[Dict[str, Any]]:
        """Each server's site (Public Suffix List) and whether it is the organization's."""
        if not traffic:
            return traffic
        own = self._own_matcher()
        traffic = dict(traffic)
        servers = []
        for server in traffic.get("servers", []):
            server = dict(server)
            server["site"] = server.get("site") or publicsuffix.site(server.get("name") or server.get("server_ip", ""))
            server["yours"] = own(server)
            servers.append(server)
        traffic["servers"] = servers
        return traffic

    def network_state(self) -> Dict[str, Any]:
        results = self._network_results()
        with self._network_lock:
            job = dict(self._network_job)
        return {"settings": self.network_settings(), "job": job, "range": results.get("range"),
                "traffic": self._decorate_traffic(results.get("traffic")), "capture": self.network_capture_support(),
                "capture_seconds": list(NETWORK_CAPTURE_SECONDS)}

    def _start_network_job(self, kind: str, label: str, work: Callable[[], None],
                           ends_unix: Optional[int] = None) -> Dict[str, Any]:
        with self._network_lock:
            if self._network_job.get("state") == "running":
                raise ValueError(f"{self._network_job.get('label', 'A network job')} is still running")
            self._network_stop.clear()
            self._network_job = {"state": "running", "kind": kind, "label": label,
                                 "started_unix": int(time.time()), "ends_unix": ends_unix, "progress": ""}

        def run() -> None:
            error = None
            try:
                work()
            except Exception as exc:  # noqa: BLE001 - shown to the user
                error = str(exc) or exc.__class__.__name__
            with self._network_lock:
                self._network_job.update(state="error" if error else "done", error=error,
                                         finished_unix=int(time.time()),
                                         stopped=self._network_stop.is_set())
        threading.Thread(target=run, name=f"veloce-network-{kind}", daemon=True).start()
        return self.network_state()

    def _network_progress(self, text: str) -> None:
        with self._network_lock:
            self._network_job["progress"] = text

    def _run_range_scan(self, record_progress: bool = True) -> Optional[Dict[str, Any]]:
        settings = self.network_settings()
        if not settings["targets"]:
            return None
        targets = netscan.parse_targets(settings["targets"])
        ports = netscan.parse_ports(settings["ports"])
        progress = (lambda done, total: self._network_progress(f"{done} of {total} checked")) \
            if record_progress else None
        result = netscan.scan(targets, ports, progress=progress, should_stop=self._network_stop.is_set)
        result["targets"] = settings["targets"]
        self._save_network_results("range", result)
        return result

    def start_network_scan(self) -> Dict[str, Any]:
        settings = self.network_settings()
        if not settings["targets"]:
            raise ValueError("Enter the addresses to scan first, for example 10.0.0.0/24")
        count = len(netscan.parse_targets(settings["targets"])) * len(netscan.parse_ports(settings["ports"]))
        return self._start_network_job("range", f"Scanning {count} address and port pairs",
                                       lambda: self._run_range_scan())

    def _analyze_capture(self, path: Path, source: str, captured_unix: int, seconds: Optional[int]) -> None:
        self._network_progress("Reading the handshakes in the capture")
        analysis = netcapture.analyze(path, progress=lambda n: self._network_progress(f"{n:,} packets read"),
                                      should_stop=self._network_stop.is_set)
        summary = netcapture.summarize(analysis)
        summary.update(source=source, captured_unix=captured_unix, seconds=seconds)
        self._save_network_results("traffic", summary)

    def start_capture(self, seconds: Any) -> Dict[str, Any]:
        try:
            seconds = int(seconds)
        except (TypeError, ValueError):
            raise ValueError("Choose how long to listen") from None
        if seconds not in NETWORK_CAPTURE_SECONDS:
            raise ValueError("Choose 30 seconds, 1, 2 or 5 minutes")
        support = self.network_capture_support()
        if not support["live"]:
            raise ValueError(support["note"])
        workdir = _user_state_dir() / "network-capture"
        stop_file = workdir / "stop"

        def work() -> None:
            shutil.rmtree(workdir, ignore_errors=True)
            workdir.mkdir(parents=True, exist_ok=True)
            started = int(time.time())
            def watch() -> None:
                # Stop: tell the capture (also an elevated pktmon script) to end.
                if self._network_stop.wait(seconds + 600):
                    try:
                        stop_file.touch()
                    except OSError:
                        pass                            # the capture has already finished
            watcher = threading.Thread(target=watch, daemon=True)
            watcher.start()
            try:
                self._network_progress("Listening")
                capture_file = netcapture.capture(seconds, workdir, stop_file)
                self._network_stop.clear()              # Stop ends the listening, not the analysis
                self._analyze_capture(capture_file, "live capture", started, int(time.time()) - started)
            finally:
                # Packets are never kept: only the handshake summary is.
                shutil.rmtree(workdir, ignore_errors=True)
        return self._start_network_job("capture", f"Listening for {seconds} seconds", work,
                                       ends_unix=int(time.time()) + seconds)

    def analyze_capture_file(self, path: str) -> Dict[str, Any]:
        path = (path or "").strip().strip('"')
        if not path:
            raise ValueError("Choose a .pcap or .pcapng capture file")
        file = Path(path).expanduser()
        if not file.is_file():
            raise ValueError(f"Capture file not found: {path}")
        with open(file, "rb") as handle:
            if handle.read(4) not in (b"\x0a\x0d\x0d\x0a", b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4",
                                       b"\x4d\x3c\xb2\xa1", b"\xa1\xb2\x3c\x4d"):
                raise ValueError("That file is not a pcap or pcapng capture")
        return self._start_network_job(
            "analyze", f"Reading {file.name}",
            lambda: self._analyze_capture(file, f"capture file {file.name}", int(file.stat().st_mtime), None))

    def stop_network(self) -> Dict[str, Any]:
        self._network_stop.set()
        return self.network_state()

    def clear_network(self, which: str) -> Dict[str, Any]:
        if which not in ("range", "traffic"):
            raise ValueError("which must be range or traffic")
        self._save_network_results(which, None)
        return self.network_state()

    def network_findings(self) -> List[Dict[str, Any]]:
        results = self._network_results()
        findings: List[Dict[str, Any]] = []
        if results.get("range"):
            findings += netscan.to_findings(results["range"])
        if results.get("traffic"):
            traffic = results["traffic"]
            findings += netcapture.to_findings(traffic, source=str(traffic.get("source") or "traffic capture"),
                                               own=self._own_matcher())
        return findings

    def select_capture_file(self) -> str:
        if platform.system() != "Windows":
            if shutil.which("zenity"):
                command = ["zenity", "--file-selection", "--title=Choose a capture file",
                           "--file-filter=Captures | *.pcap *.pcapng *.cap"]
            elif platform.system() == "Darwin":
                command = ["osascript", "-e", 'POSIX path of (choose file with prompt "Choose a capture file")']
            else:
                raise RuntimeError("No graphical file picker is installed: type the path instead")
        else:
            command = [
                "powershell.exe", "-NoProfile", "-STA", "-Command",
                "Add-Type -AssemblyName System.Windows.Forms; "
                # An invisible, top-most owner window, so the dialog opens in
                # front of Veloce instead of behind it (as for the folder picker).
                "$owner=New-Object System.Windows.Forms.Form; "
                "$owner.StartPosition='CenterScreen'; "
                "$owner.Size=New-Object System.Drawing.Size(1,1); "
                "$owner.ShowInTaskbar=$false; "
                "$owner.FormBorderStyle='FixedToolWindow'; "
                "$owner.Opacity=0; $owner.TopMost=$true; "
                "$owner.Show(); $owner.Activate(); "
                "[System.Windows.Forms.Application]::DoEvents(); "
                "$d=New-Object System.Windows.Forms.OpenFileDialog; "
                "$d.Title='Choose a capture file'; "
                "$d.Filter='Packet captures (*.pcapng;*.pcap;*.cap)|*.pcapng;*.pcap;*.cap|All files (*.*)|*.*'; "
                "try { if($d.ShowDialog($owner) -eq 'OK'){$d.FileName} } "
                "finally { $d.Dispose(); $owner.Close(); $owner.Dispose() }",
            ]
        completed = subprocess.run(command, capture_output=True, text=True, timeout=300, check=False,
                                   **_subprocess_kwargs())
        selected = completed.stdout.strip()
        return selected if completed.returncode == 0 and selected else ""

    # ------------------------------------------------------ scan schedule
    # One schedule (on/off, every N minutes/hours/days/weeks) drives both the
    # in-app timer and, once saved, the operating-system task that scans
    # while Veloce is closed (Windows Task Scheduler, systemd, launchd).

    def scan_schedule(self) -> Dict[str, Any]:
        """The stored scan schedule; anything unreadable is the default."""
        settings = _read_json(self._settings_path()) or {}
        stored = settings.get("scan_schedule")
        if not isinstance(stored, dict):
            stored = self._legacy_schedule(settings)
        schedule = dict(SCHEDULE_DEFAULT)
        if isinstance(stored, dict):
            every, unit = stored.get("every"), stored.get("unit")
            if (isinstance(every, int) and not isinstance(every, bool)
                    and unit in SCHEDULE_UNITS and SCHEDULE_MIN_SECONDS
                    <= every * SCHEDULE_UNITS[unit] <= SCHEDULE_MAX_SECONDS):
                schedule.update({"every": every, "unit": unit})
            if isinstance(stored.get("enabled"), bool):
                schedule["enabled"] = stored["enabled"]
        schedule["interval_seconds"] = (
            schedule["every"] * SCHEDULE_UNITS[schedule["unit"]])
        return schedule

    @staticmethod
    def _legacy_schedule(settings: Dict[str, Any]) -> Optional[Dict[str, Any]]:
        """A preset saved by an earlier build ("off", "30m" ... "daily")."""
        old = settings.get("schedule")
        interval = old.get("interval") if isinstance(old, dict) else None
        if interval == "off":
            return {"enabled": False, "every": 24, "unit": "hours"}
        seconds = LEGACY_INTERVALS.get(interval or "")
        if not seconds:
            return None
        if seconds < 3600:
            return {"enabled": True, "every": seconds // 60, "unit": "minutes"}
        return {"enabled": True, "every": seconds // 3600, "unit": "hours"}

    @staticmethod
    def _schedule_chosen(settings: Dict[str, Any]) -> bool:
        """The client saved a schedule (the default alone registers no task)."""
        old = settings.get("schedule")
        return isinstance(settings.get("scan_schedule"), dict) or (
            isinstance(old, dict) and bool(old.get("chosen")))

    @staticmethod
    def _background_record(settings: Dict[str, Any]) -> Dict[str, Any]:
        record = settings.get("scan_schedule_background")
        if isinstance(record, dict):
            return record
        old = settings.get("schedule")
        return (old.get("background") or {}) if isinstance(old, dict) else {}

    def _os_scheduler(self) -> OsScheduler:
        runner = getattr(self, "os_runner", None)
        kwargs: Dict[str, Any] = {"runner": runner} if runner else {}
        if os.environ.get("VELOCE_BACKGROUND_TASK", "").strip() == "0":
            # No operating-system task (administrators; the test suite):
            # the schedule runs while Veloce is open.
            kwargs["system"] = "disabled"
        return OsScheduler(_user_state_dir(), **kwargs)

    def set_scan_schedule(self, enabled: Any, every: Any, unit: Any) -> Dict[str, Any]:
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be true or false")
        if isinstance(every, bool) or not isinstance(every, int) or every < 1:
            raise ValueError("The interval must be a whole number of 1 or more")
        if unit not in SCHEDULE_UNITS:
            raise ValueError("The unit must be minutes, hours, days, or weeks")
        seconds = every * SCHEDULE_UNITS[unit]
        if not SCHEDULE_MIN_SECONDS <= seconds <= SCHEDULE_MAX_SECONDS:
            raise ValueError("The interval must be between 15 minutes and "
                             "366 days")
        scheduler = self._os_scheduler()
        try:
            status = scheduler.install(seconds, self.scan_wake()) if enabled else scheduler.remove()
        except Exception as exc:  # the schedule still runs while Veloce is open
            status = TaskStatus(True, False, seconds, str(exc), scheduler.mechanism)
        settings = _read_json(self._settings_path()) or {}
        settings["scan_schedule"] = {
            "enabled": enabled, "every": every, "unit": unit}
        settings["scan_schedule_background"] = dict(status.to_dict(), changed_unix=int(time.time()))
        settings.pop("schedule", None)  # preset format of earlier builds
        _write_private_json(self._settings_path(), settings)
        # A shorter interval can make a scan due at once.
        self.maybe_auto_discover()
        return self._schedule_view()

    def ensure_background_task(self) -> None:
        """At launch: put back the background task of a saved schedule if it
        was removed outside the application, points at another copy of the
        application, or has another interval. A task in place keeps its
        timing."""
        settings = _read_json(self._settings_path()) or {}
        if not self._schedule_chosen(settings):
            return
        schedule = self.scan_schedule()
        if not schedule["enabled"]:
            return
        seconds = schedule["interval_seconds"]
        scheduler = self._os_scheduler()
        previous = self._background_record(settings)
        try:
            wake = self.scan_wake() and scheduler.supports_wake
            if previous.get("registered") and previous.get("command") == scheduler.command \
                    and previous.get("interval") == seconds and bool(previous.get("wake")) == wake \
                    and scheduler.is_registered(wake):
                return
            status = scheduler.install(seconds, wake)
        except Exception as exc:  # launch boundary
            status = TaskStatus(True, False, seconds, str(exc), scheduler.mechanism)
        settings = _read_json(self._settings_path()) or {}
        settings["scan_schedule"] = {k: schedule[k] for k in ("enabled", "every", "unit")}
        settings["scan_schedule_background"] = status.to_dict()
        settings.pop("schedule", None)
        _write_private_json(self._settings_path(), settings)

    def scan_wake(self) -> bool:
        """Wake the computer for scheduled scans when it is plugged in
        (Windows). Off by default: a laptop in a bag stays asleep."""
        settings = _read_json(self._settings_path()) or {}
        return settings.get("scan_wake") is True

    def set_scan_wake(self, enabled: Any) -> Dict[str, Any]:
        if not isinstance(enabled, bool):
            raise ValueError("enabled must be true or false")
        scheduler = self._os_scheduler()
        if enabled and not scheduler.supports_wake:
            raise ValueError("Waking the computer for a scan is available on Windows only")
        settings = _read_json(self._settings_path()) or {}
        settings["scan_wake"] = enabled
        _write_private_json(self._settings_path(), settings)
        schedule = self.scan_schedule()
        if schedule["enabled"] and self._schedule_chosen(settings):
            try:  # same interval; the wake task is added or removed
                status = scheduler.install(schedule["interval_seconds"], enabled)
            except Exception as exc:  # the schedule still runs while Veloce is open
                status = TaskStatus(True, False, schedule["interval_seconds"], str(exc), scheduler.mechanism)
            settings = _read_json(self._settings_path()) or {}
            # The interval did not change: keep the time it last changed.
            changed = self._background_record(settings).get("changed_unix") or int(time.time())
            settings["scan_schedule_background"] = dict(status.to_dict(), changed_unix=changed)
            _write_private_json(self._settings_path(), settings)
        return self._schedule_view()

    def _catch_up_path(self) -> Path:
        return _user_state_dir() / "catch-up.json"

    def _catch_up_unix(self) -> int:
        """When a scan missed while the computer was off or asleep will run
        (0: none waiting)."""
        at = int((_read_json(self._catch_up_path()) or {}).get("at", 0) or 0)
        return at if at > time.time() - 2 * CATCH_UP_DELAY else 0

    def _schedule_gap(self, previous_unix: int, now_unix: int) -> Optional[Dict[str, Any]]:
        """Scheduled scans that did not happen between two scans: the
        computer was off, asleep or signed out (or Veloce closed, without the
        background task). None when the schedule was off or changed since."""
        schedule = self.scan_schedule()
        settings = _read_json(self._settings_path()) or {}
        changed = int(self._background_record(settings).get("changed_unix", 0) or 0)
        if not schedule["enabled"] or not previous_unix or changed > previous_unix:
            return None
        seconds = schedule["interval_seconds"]
        elapsed = now_unix - previous_unix
        if elapsed <= max(seconds * 1.5, seconds + 1800):
            return None
        return {"from_unix": int(previous_unix), "to_unix": int(now_unix),
                "missed": max(1, int(elapsed // seconds) - 1),
                "background": self._background_owns_schedule()}

    def _background_owns_schedule(self) -> bool:
        """The registered background task runs the schedule; the open
        application then starts no scheduled scans of its own."""
        settings = _read_json(self._settings_path()) or {}
        return (self.scan_schedule()["enabled"] and self._schedule_chosen(settings)
                and bool(self._background_record(settings).get("registered")))

    def _schedule_view(self) -> Dict[str, Any]:
        """The schedule with the time of the next scan and what ran last."""
        schedule = self.scan_schedule()
        settings = _read_json(self._settings_path()) or {}
        background = self._background_record(settings)
        seconds = schedule["interval_seconds"]
        state = self._scan_state()
        last = int(state.get("last_completed_unix", 0) or 0)
        if not schedule["enabled"]:
            next_due = 0
        elif (self._background_owns_schedule() and background.get("start_unix")
              and background.get("interval") == seconds and seconds <= MAX_REPEAT):
            # The background task runs at its start time, then every interval.
            start, now = int(background["start_unix"]), int(time.time())
            next_due = start if now < start else start + ((now - start) // seconds + 1) * seconds
        else:
            last_run = self._schedule_base()
            next_due = int(last_run + seconds) if last_run else 0
        schedule.update({
            "next_due_unix": next_due,
            "background": {
                "registered": bool(background.get("registered")) and schedule["enabled"],
                "mechanism": background.get("mechanism") or OsScheduler(_user_state_dir()).mechanism,
                "detail": background.get("detail", ""),
                "chosen": self._schedule_chosen(settings),
            },
            "last_completed_unix": last,
            "last_trigger": state.get("last_trigger", ""),
            "last_error": state.get("last_error"),
            "last_outcome": state.get("last_outcome") if int(state.get("last_attempt_unix", 0) or 0) > last else None,
            "last_attempt_unix": int(state.get("last_attempt_unix", 0) or 0),
            "keep_reports": self._keep_reports(),
            "report_bytes": self._latest_report_bytes(),
            "wake": self.scan_wake(),
            "wake_supported": self._os_scheduler().supports_wake,
            "catch_up_unix": self._catch_up_unix() if schedule["enabled"] else 0,
        })
        if schedule["catch_up_unix"]:
            schedule["next_due_unix"] = schedule["catch_up_unix"]
        schedule["background"]["wake"] = bool(background.get("wake")) and schedule["enabled"]
        return schedule

    def set_keep_reports(self, count: Any) -> Dict[str, Any]:
        """How many dated report folders to keep (older ones are deleted)."""
        if isinstance(count, bool) or not isinstance(count, int) or not 2 <= count <= 500:
            raise ValueError("Keep between 2 and 500 reports")
        settings = _read_json(self._settings_path()) or {}
        settings["keep_reports"] = count
        _write_private_json(self._settings_path(), settings)
        self._prune_reports()
        return self._schedule_view()

    def _latest_report_bytes(self) -> int:
        latest = self.latest_report_dir()
        if latest is None:
            return 0
        try:
            return sum(p.stat().st_size for p in latest.iterdir() if p.is_file())
        except OSError:
            return 0

    def _keep_reports(self) -> int:
        settings = _read_json(self._settings_path()) or {}
        try:
            return max(2, min(500, int(settings.get("keep_reports", KEEP_REPORTS))))
        except (TypeError, ValueError):
            return KEEP_REPORTS

    def start_scheduler(self) -> None:
        """Run the scan schedule for as long as this process lives. Scans do
        not depend on the qSearch page being open."""
        with self.state_lock:
            if self._scheduler is not None and self._scheduler.is_alive():
                return
            self._scheduler_stop.clear()
            self._scheduler = threading.Thread(
                target=self._scheduler_loop, daemon=True,
                name="qsearch-scheduler")
            self._scheduler.start()

    def stop_scheduler(self) -> None:
        self._scheduler_stop.set()

    def _scheduler_loop(self) -> None:
        while not self._scheduler_stop.wait(SCHEDULER_TICK_SECONDS):
            try:
                self._refresh_license_async()
                self.maybe_auto_discover()
            except Exception:  # background boundary; the next tick retries
                pass

    # ----------------------------------------------------- scan reports

    def _load_cached_result(self) -> None:
        """Show the previous report at launch while a new run starts."""
        with self.state_lock:
            if self._cache_loaded:
                return
            self._cache_loaded = True
        self._reload_latest()

    def _reload_latest(self) -> None:
        latest = self.latest_report_dir()
        if latest is None:
            return
        try:
            result = load_report(latest, self._report_excludes())
        except (RuntimeError, OSError, ValueError):
            return
        result["changes"] = self._changes_for(result.get("scan_id"))
        with self.state_lock:
            self.discovery_result = result
            if self.discovery["state"] in ("idle", "complete"):
                self.discovery["completed_at"] = (
                    self._scan_state().get("last_completed_unix")
                    or result.get("generated_unix") or None)

    def _pick_up_background_results(self) -> None:
        """A scheduled run (app closed or not) wrote a newer report."""
        state = self._scan_state()
        with self.state_lock:
            shown = (self.discovery_result or {}).get("scan_id")
            running = self.discovery["state"] == "running"
        if state.get("last_scan_id") and state["last_scan_id"] != shown and not running:
            self._reload_latest()

    def _changes_for(self, scan_id: Optional[str]) -> Optional[Dict[str, Any]]:
        history = self._history()
        diff = history.load_diff(scan_id) if scan_id else None
        if not diff:
            return None
        trend = []
        for summary in history.trend()[-TREND_POINTS:]:
            trend.append({k: summary.get(k) for k in (
                "scan_id", "generated_unix", "readiness_percent",
                "quantum_vulnerable", "pqc_ready", "findings_total")})
        previous = None
        if diff.get("previous_scan_id"):
            try:
                previous = history.load_summary(diff["previous_scan_id"]).get("generated_unix")
            except (OSError, ValueError):
                previous = None
        return {
            "baseline": bool(diff.get("baseline")),
            "previous_generated_unix": previous,
            "new_findings": diff.get("new_findings", 0),
            "resolved_findings": diff.get("resolved_findings", 0),
            "new_algorithms": diff.get("new_algorithms", [])[:40],
            "removed_algorithms": diff.get("removed_algorithms", [])[:40],
            "readiness_delta": diff.get("readiness_delta", 0),
            "scanner_changed": bool(diff.get("scanner_changed")),
            "gap": diff.get("gap"),
            "new_by_classification": diff.get("new_by_classification", {}),
            "algorithm_changes": diff.get("algorithm_changes", [])[:12],
            "new": diff.get("new", [])[:MAX_UI_CHANGES],
            "resolved": diff.get("resolved", [])[:MAX_UI_CHANGES],
            "trend": trend,
        }

    def start_discovery(self, trigger: str) -> Dict[str, Any]:
        """Start one qSearch run unless one is already running."""
        if not self.license_status()["qsearch_enabled"]:
            raise RuntimeError("qSearch is locked until a Lightrider API key "
                               "is active")
        qsearch = find_tool("qsearch", "VELOCE_QSEARCH")
        if qsearch is None:
            raise RuntimeError("qSearch executable is not installed in this release")
        with self.state_lock:
            if self.discovery["state"] == "running":
                return dict(self.discovery)
            if self._background_scan_running():
                # The scheduled run finishes the work; its report is picked up.
                return {"state": "running", "trigger": "background",
                        "started_at": None, "completed_at": None, "error": None,
                        "skipped_folders": []}
            self._stop_requested = False
            self.discovery = {
                "state": "running", "trigger": trigger,
                "started_at": time.time(), "completed_at": None,
                "error": None, "skipped_folders": []}
            snapshot = dict(self.discovery)
        threading.Thread(target=self._run_discovery, args=(qsearch, trigger),
                         daemon=True, name="qsearch-auto").start()
        return snapshot

    def maybe_auto_discover(self, trigger: str = "") -> None:
        """Run discovery when it is due: on activation, when the watched
        folders change, when no report exists yet, and when the scan schedule
        says so. A scan that came due while the application was closed runs
        at the next launch, unless the background task runs the schedule."""
        if not self.license_status()["qsearch_enabled"]:
            return
        if find_tool("qsearch", "VELOCE_QSEARCH") is None:
            return
        self._load_cached_result()  # the previous report dates the next scan
        schedule = self.scan_schedule()
        background_owns = self._background_owns_schedule()
        last = self._schedule_base()
        with self.state_lock:
            if self.discovery["state"] == "running":
                # A folder change during a run is picked up by one more run.
                self._rescan_pending = trigger == "folders" or self._rescan_pending
                return
            now = time.time()
            if trigger in ("activation", "folders"):
                reason = trigger
            elif not schedule["enabled"]:
                return
            elif not last:
                reason = "first"
            elif background_owns:
                return  # the operating-system task runs the schedule
            elif (now - last >= schedule["interval_seconds"]
                  or last > now + 60):  # the clock was set back
                reason = "schedule"
            else:
                return
        if self._background_scan_running():
            return
        try:
            self.start_discovery(reason)
        except RuntimeError:
            pass

    def _agent_cbom_file(self, directory: Path) -> Optional[Path]:
        """Export the agent's own CBOM records for the merge, when it runs."""
        cli = self._runtime_cli()
        if cli is None:
            return None
        self._packaged_endpoint()
        try:
            completed = subprocess.run(
                [str(cli), "--json", "cbom"], capture_output=True, text=True,
                timeout=20, check=False, **_subprocess_kwargs())
            value = json.loads(completed.stdout)
        except (OSError, subprocess.TimeoutExpired, json.JSONDecodeError):
            return None
        if completed.returncode != 0 or not isinstance(value, dict) \
                or value.get("ok") is not True:
            return None
        target = directory / "agent-cbom.json"
        target.write_text(completed.stdout, encoding="utf-8")
        return target

    def _perform_scan(self, qsearch: Path, trigger: str) -> Tuple[Path, Run, Dict[str, Any], Dict[str, Any], List[str]]:
        """Run qSearch into a staging folder, then publish it as a dated report:
        filtered counts, CycloneDX 1.6 CBOM, history entry, scan-summary.txt."""
        root = self.report_root()
        root.mkdir(parents=True, exist_ok=True)
        # The caller holds the scan lock: staging folders left by a scan that
        # was killed are not in use any more.
        for leftover in root.glob(".qsearch-staging-*"):
            shutil.rmtree(leftover, ignore_errors=True)
        staging = root / f".qsearch-staging-{uuid.uuid4().hex[:8]}"
        skipped: List[str] = []
        try:
            staging.mkdir(parents=True, exist_ok=True)
            command = [str(qsearch), "auto", "--out", str(staging), "--quiet"]
            for folder in self.watch_folders():
                if Path(folder).is_dir():
                    command += ["--root", folder]
                else:
                    skipped.append(folder)
            if self.skip_folders() and _qsearch_supports(qsearch, "--skip"):
                for folder in self.skip_folders():
                    command += ["--skip", folder]
            # Manually collected OMB M-23-02 items, when the client keeps
            # them in this file (docs/cisa-acdi-alignment.md).
            profile = self.report_root() / "inventory-profile.json"
            if profile.is_file():
                command += ["--inventory-profile", str(profile)]
            agent_cbom = self._agent_cbom_file(staging)
            if agent_cbom is not None:
                command += ["--merge-agent-cbom", str(agent_cbom)]
            # External TLS check first: a qSearch that reads extra findings
            # carries the results into every output (findings, CBOM,
            # inventory); an older one gets them added afterwards.
            tls_results = self.run_tls_check() if self.tls_endpoints() else []
            # Network discovery: a fresh range scan when set to run with every
            # scan, then the latest range and traffic results.
            if self.network_settings()["with_scan"] and self.network_settings()["targets"]:
                try:
                    self._run_range_scan(record_progress=False)
                except (ValueError, OSError):
                    pass                                # the last stored range results are used
            network = self._network_results()
            network["traffic"] = self._decorate_traffic(network.get("traffic"))
            if not network["traffic"]:
                network.pop("traffic")
            extra = tlsprobe.to_findings(tls_results) + self.network_findings()
            extra_findings: Optional[Path] = None
            tls_in_scan = bool(extra) and _qsearch_supports(qsearch, "--extra-findings")
            if tls_in_scan:
                extra_findings = _user_state_dir() / "external-findings.json"
                _write_private_json(extra_findings, {"findings": extra})
                command += ["--extra-findings", str(extra_findings)]
            kwargs = _subprocess_kwargs()
            if os.name == "nt":
                kwargs["creationflags"] = kwargs.get("creationflags", 0) | getattr(
                    subprocess, "BELOW_NORMAL_PRIORITY_CLASS", 0)
            try:
                proc = subprocess.Popen(
                    command, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    text=True, **kwargs)
            except OSError as exc:
                if agent_cbom is not None:
                    agent_cbom.unlink(missing_ok=True)
                raise launch_error(exc, qsearch.name) from exc
            with self.state_lock:
                self._scan_proc = proc
            try:
                self._scan_proc_path().write_text(str(proc.pid), encoding="utf-8")
                stdout, stderr = _wait_for_scan(proc, lambda: self._stop_requested)
            finally:
                with self.state_lock:
                    self._scan_proc = None
                try:
                    self._scan_proc_path().unlink()
                except OSError:
                    pass
                if agent_cbom is not None:
                    agent_cbom.unlink(missing_ok=True)
                if extra_findings is not None:
                    extra_findings.unlink(missing_ok=True)
            if self._stop_requested:
                raise ScanStopped("Scan stopped")
            if proc.returncode != 0:
                detail = (stderr or "").strip() or (stdout or "").strip()
                raise RuntimeError(detail or f"qSearch exited {proc.returncode}")
            load_report(staging)  # refuse to publish an incomplete report
            if self._stop_requested:
                raise ScanStopped("Scan stopped")
            if tls_results:
                (staging / "tls-check.json").write_text(
                    json.dumps({"checked_unix": int(time.time()), "results": tls_results}, indent=2) + "\n",
                    encoding="utf-8")
            if network.get("range") or network.get("traffic"):
                (staging / "network-discovery.json").write_text(
                    json.dumps(network, indent=2, default=str) + "\n", encoding="utf-8")
            if extra and not tls_in_scan:
                _append_findings(staging / "findings.json", extra)

            run = load_run(staging, exclude_dirs=self._report_excludes())
            original = staging / "cbom.cdx.json"
            cbom = _read_json(original) or {}
            if not _modern_cbom(cbom):
                # qSearch before 1.4 wrote a sparse CBOM: rebuild it here and
                # keep its own beside it.
                cbom = build_cbom(run)
                if original.is_file():
                    os.replace(original, staging / "cbom.qsearch.cdx.json")
                original.write_text(json.dumps(cbom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            # Signed last: nothing changes the CBOM after this.
            cbom, signature = self._sign_cbom(cbom)
            if signature["signed"]:
                original.write_text(json.dumps(cbom, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            (staging / "signature-check.json").write_text(json.dumps(signature, indent=2) + "\n", encoding="utf-8")
            history = self._history()
            previous_id = history.latest_id()
            try:
                previous_unix = int(history.load_summary(previous_id).get("generated_unix") or 0) \
                    if previous_id and previous_id != run.scan_id else 0
            except (OSError, ValueError):
                previous_unix = 0
            diff = history.record(run, extra={"trigger": trigger,
                                              "scanner_sha256": _file_sha256(qsearch)},
                                  notes={"gap": self._schedule_gap(previous_unix, run.generated_unix)})
            final = self._dated_report_dir(run.generated_unix)
            (staging / "changes.json").write_text(
                json.dumps(diff, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
            (staging / "scan-summary.txt").write_text(
                scan_summary_text(run, diff, trigger, final.name, skipped,
                                  cbom_rebuilt=(staging / "cbom.qsearch.cdx.json").is_file(),
                                  signature=signature)
                + tls_summary_text(tls_results) + network_summary_text(network), encoding="utf-8")
            staging.rename(final)
        except Exception:
            shutil.rmtree(staging, ignore_errors=True)
            raise
        self._index_report(final, run)
        self._prune_reports()
        _write_private_json(self._scan_state_path(), {
            "last_completed_unix": int(time.time()), "last_scan_id": run.scan_id,
            "last_report": str(final), "last_trigger": trigger, "last_error": None})
        return final, run, diff, cbom, skipped

    def _dated_report_dir(self, generated_unix: int) -> Path:
        stamp = time.strftime("%Y%m%d-%H%M%S", time.localtime(generated_unix or time.time()))
        base = self.report_root() / f"{REPORT_PREFIX}{stamp}"
        candidate, n = base, 2
        while candidate.exists():
            candidate = base.with_name(f"{base.name}-{n}")
            n += 1
        return candidate

    def _index_report(self, final: Path, run: Run) -> None:
        index = _read_json(self._reports_index_path()) or {}
        reports = [r for r in index.get("reports", []) if isinstance(r, dict)]
        reports.append({"path": str(final), "scan_id": run.scan_id,
                        "generated_unix": run.generated_unix,
                        "created_unix": int(time.time())})
        _write_private_json(self._reports_index_path(), {"reports": reports})

    def _prune_reports(self) -> None:
        """Keep the newest report folders this application wrote; never touch
        anything else in the reports folder."""
        index = _read_json(self._reports_index_path()) or {}
        reports = [r for r in index.get("reports", []) if isinstance(r, dict)]
        keep = self._keep_reports()
        root = self.report_root().resolve()
        survivors = []
        for position, entry in enumerate(reports):
            path = Path(str(entry.get("path", "")))
            if position >= len(reports) - keep:
                if path.exists():
                    survivors.append(entry)
                continue
            try:
                inside = path.resolve().parent == root
            except OSError:
                inside = False
            if inside and path.name.startswith(REPORT_PREFIX) and (path / "qsearch-run.log").is_file():
                shutil.rmtree(path, ignore_errors=True)
        _write_private_json(self._reports_index_path(), {"reports": survivors})

    def _run_discovery(self, qsearch: Path, trigger: str = "manual") -> None:
        stopped = False
        error: Optional[str] = None
        result: Optional[Dict[str, Any]] = None
        skipped: List[str] = []
        delivery: Optional[Tuple[Run, Dict[str, Any], Dict[str, Any]]] = None
        try:
            with self._scan_lock():
                final, run, diff, cbom, skipped = self._perform_scan(qsearch, trigger)
            result = load_report(final, self._report_excludes())
            result["changes"] = self._changes_for(run.scan_id)
            delivery = (run, diff, cbom)
        except ScanStopped:
            stopped = True
            self._record_attempt("stopped", trigger=trigger)
        except Exception as exc:  # background job boundary
            error = str(exc)
            self._record_attempt("failed", error, trigger)
        with self.state_lock:
            if result is not None:
                self.discovery_result = result
            self._stop_requested = False
            self.discovery.update({
                "state": "stopped" if stopped else ("failed" if error else "complete"),
                "completed_at": time.time(), "error": error,
                "skipped_folders": skipped})
            pending, self._rescan_pending = self._rescan_pending, False
        if delivery is not None:
            threading.Thread(target=self.deliver_after_scan, args=delivery,
                             daemon=True, name="integrations-auto").start()
        if pending:
            self.maybe_auto_discover("folders")

    def scan_once(self, force: bool = False) -> int:
        """`--scan-once`: the scheduled run. One scan, deliveries, exit.
        Exit codes: 0 done or skipped, 1 scan failed, 3 locked, 4 no qSearch."""
        log = _ScanLog(_user_state_dir() / "logs" / "scheduled-scan.log")
        try:  # re-checks the key with Lightrider when a check is due
            status = self.refresh_license()
        except Exception as exc:  # network boundary: the stored verdict stands
            log.write(f"key check failed: {exc}")
            status = self.license_status()
        if not status["qsearch_enabled"]:
            log.write(f"skipped: qSearch is locked (key state {status.get('state')}: "
                      f"{status.get('message', '')})")
            return 3
        schedule = self.scan_schedule()
        if not force and not schedule["enabled"]:
            log.write("skipped: automatic scans are off")
            return 0
        seconds = schedule["interval_seconds"]
        last = self._last_run_unix()
        # The task runs every interval (a schedule longer than 31 days is
        # checked daily): skip when a scan already ran in this interval.
        wait = seconds / 2 if seconds <= MAX_REPEAT else seconds - 3600
        if not force and last and time.time() - last < wait:
            log.write(f"skipped: last scan finished {int(time.time() - last)}s ago")
            return 0
        qsearch = find_tool("qsearch", "VELOCE_QSEARCH")
        if qsearch is None:
            log.write("failed: qSearch executable not found")
            return 4
        late = time.time() - (last + seconds) if last else 0
        if not force and late > CATCH_UP_GRACE and seconds <= MAX_REPEAT:
            # Task Scheduler starts a missed run as soon as the computer is
            # back: give the start-up its 10 minutes first.
            at = int(time.time() + CATCH_UP_DELAY)
            _write_private_json(self._catch_up_path(), {"at": at})
            log.write(f"scan missed while the computer was off or asleep ({int(late // 60)} min late): "
                      f"catching up at {_local_time(at)}")
            try:
                self._sleep(CATCH_UP_DELAY)
            finally:
                self._catch_up_path().unlink(missing_ok=True)
            if self._last_run_unix() > last:
                log.write("skipped: a scan ran while waiting")
                return 0
        started = time.time()
        try:
            with self._scan_lock(), _keep_awake():
                final, run, diff, cbom, _ = self._perform_scan(qsearch, "scheduled")
        except RuntimeError as exc:
            if "in progress" in str(exc):
                log.write("skipped: another scan is running")
                return 0
            log.write(f"failed: {exc}")
            self._record_attempt("failed", str(exc), "scheduled")
            return 1
        summary = run.summary()
        log.write(f"scan {run.scan_id} -> {final} in {time.time() - started:.0f}s; "
                  f"findings {summary['findings_total']}, readiness {summary['readiness_percent']}%, "
                  f"new {diff.get('new_findings', 0)}, resolved {diff.get('resolved_findings', 0)}")
        for item in self.deliver_after_scan(run, diff, cbom):
            log.write(f"deliver {item['target']}: {'ok' if item['ok'] else 'FAILED'} {item['detail']}")
        return 0

    def qsearch_overview(self) -> Dict[str, Any]:
        """Everything the qSearch page shows; starts due work as a side effect."""
        self._refresh_license_async()
        license_status = self.license_status()
        enabled = license_status["qsearch_enabled"]
        if enabled:
            self._load_cached_result()
            self._pick_up_background_results()
            self.maybe_auto_discover()
        with self.state_lock:
            discovery = dict(self.discovery)
            result = self.discovery_result if enabled else None
        if discovery["state"] != "running" and self._background_scan_running():
            discovery.update({"state": "running", "trigger": "background"})
        schedule = self._schedule_view()
        discovery["next_due_unix"] = schedule["next_due_unix"]
        return {
            "license": license_status,
            "schedule": schedule,
            "qsearch_available":
                find_tool("qsearch", "VELOCE_QSEARCH") is not None,
            "discovery": discovery,
            "watch_folders": self.watch_folders() if enabled else [],
            "skip_folders": self.skip_folders() if enabled else [],
            "tls": self.tls_state() if enabled else None,
            "network": self.network_state() if enabled else None,
            "result": result,
            "integrations": self.integrations_state() if enabled else None,
        }

    # ------------------------------------------- integrations ("Migrate")

    def _integrations_path(self) -> Path:
        return _user_state_dir() / "integrations.json"

    def _integration_status_path(self) -> Path:
        return _user_state_dir() / "integrations-status.json"

    def _secret_store(self) -> SecretStore:
        return SecretStore(_user_state_dir())

    def integration_settings(self) -> Dict[str, Dict[str, Any]]:
        stored = _read_json(self._integrations_path()) or {}
        out: Dict[str, Dict[str, Any]] = {}
        for target, defaults in INTEGRATION_DEFAULTS.items():
            values = dict(defaults)
            saved = stored.get(target, {})
            if isinstance(saved, dict):
                for key, default in defaults.items():
                    if key in saved and isinstance(saved[key], type(default)):
                        values[key] = saved[key]
            out[target] = values
        if not out["cbom"]["output_dir"]:
            out["cbom"]["output_dir"] = str(self.report_root() / "CBOM exports")
        return out

    def _secret(self, target: str) -> str:
        name = INTEGRATION_SECRETS.get(target)
        if not name:
            return ""
        try:
            return resolve_secret(self._secret_store(), name, INTEGRATION_SECRET_ENV[target])
        except OSError:
            return ""

    def integrations_state(self) -> Dict[str, Any]:
        settings = self.integration_settings()
        status = _read_json(self._integration_status_path()) or {}
        targets = {}
        for target, values in settings.items():
            if target == "lightrider":
                has_secret = bool(self._platform_api_key())
            else:
                has_secret = bool(self._secret(target)) if target in INTEGRATION_SECRETS else None
            targets[target] = {
                "settings": values,
                "has_secret": has_secret,
                "configured": _integration_configured(target, values, has_secret),
                "last": status.get(target),
            }
        with self.state_lock:
            job = dict(self.delivery_job)
        return {"targets": targets, "job": job}

    def save_integration(self, target: str, values: Dict[str, Any],
                         secret: Optional[str] = None, clear_secret: bool = False) -> Dict[str, Any]:
        if target not in INTEGRATION_DEFAULTS:
            raise ValueError("unknown integration " + target)
        if not isinstance(values, dict):
            raise ValueError("settings must be an object")
        defaults = INTEGRATION_DEFAULTS[target]
        clean: Dict[str, Any] = {}
        for key, value in values.items():
            if key not in defaults:
                raise ValueError(f"unknown setting {key} for {target}")
            if not isinstance(value, type(defaults[key])):
                raise ValueError(f"{target}.{key} has the wrong type")
            clean[key] = value.strip() if isinstance(value, str) else value
        if target == "splunk" and clean.get("url") and not clean["url"].lower().startswith(("https://", "http://")):
            raise ValueError("Splunk URL must start with https://")
        if target == "sentinel" and clean.get("cloud") and clean["cloud"] not in SENTINEL_CLOUDS:
            raise ValueError("Sentinel cloud must be public or usgov")
        if target == "sentinel" and clean.get("ingestion_endpoint") and not clean["ingestion_endpoint"].lower().startswith("https://"):
            raise ValueError("The ingestion endpoint must start with https://")
        if target == "sonarqube" and clean.get("project_dir") and not Path(clean["project_dir"]).is_dir():
            raise ValueError("Choose an existing project folder")
        if target == "lightrider" and clean.get("url") and not clean["url"].lower().startswith(("https://", "http://")):
            raise ValueError("The platform address must start with https://")
        if target == "r2" and clean.get("account_id") and not re.fullmatch(r"[0-9a-fA-F]{32}", clean["account_id"]):
            raise ValueError("The Cloudflare account ID is the 32-character ID shown on the R2 page")
        if target == "r2" and clean.get("endpoint") and not clean["endpoint"].lower().startswith(("https://", "http://")):
            raise ValueError("The endpoint must start with https:// (or http:// for a local test)")
        stored = _read_json(self._integrations_path()) or {}
        current = stored.get(target, {}) if isinstance(stored.get(target), dict) else {}
        current.update(clean)
        stored[target] = current
        _write_private_json(self._integrations_path(), stored)
        name = INTEGRATION_SECRETS.get(target)
        if name and clear_secret:
            self._secret_store().clear(name)
        elif name and secret:
            self._secret_store().set(name, secret.strip())
        return self.integrations_state()

    def _sink(self, target: str, interactive: bool = False):
        values = self.integration_settings()[target]
        client = HttpClient(verify_tls=values.get("verify_tls", True),
                            ca_file=values.get("ca_file") or None,
                            timeout_s=15 if interactive else 30,
                            max_attempts=2 if interactive else 4)
        if target == "lightrider":
            return LightriderPlatformSink(self._platform_api_key(), values["url"] or LIGHTRIDER_URL,
                                          client_name=f"Veloce Desktop {APP_VERSION}", client=client)
        if target == "splunk":
            return SplunkHecSink(values["url"], self._secret("splunk"),
                                 index=values["index"] or None, client=client)
        if target == "sentinel":
            return SentinelSink(values["tenant_id"], values["client_id"], self._secret("sentinel"),
                                values["ingestion_endpoint"], values["dcr_immutable_id"],
                                stream_name=values["stream_name"] or "Custom-VeloceQSearch",
                                cloud=values["cloud"], client=client)
        if target == "sonarqube":
            return SonarQubeSink(values["project_dir"], include_pqc_ready=values["include_pqc_ready"])
        if target == "r2":
            return R2Sink(values["bucket"], values["access_key_id"], self._secret("r2"),
                          account_id=values["account_id"], endpoint=values["endpoint"],
                          prefix=values["prefix"], client=client)
        return CbomFileSink(values["output_dir"], require_valid=True)

    def test_integration(self, target: str) -> Dict[str, Any]:
        if target not in INTEGRATION_DEFAULTS:
            raise ValueError("unknown integration " + target)
        try:
            result = self._sink(target, interactive=True).test()
        except ValueError as exc:
            return {"target": target, "ok": False, "detail": str(exc)}
        return {"target": target, "ok": result.ok, "detail": result.detail}

    def _deliver(self, target: str, run: Run, diff: Optional[Dict[str, Any]],
                 cbom: Dict[str, Any], findings_mode: str, interactive: bool) -> Dict[str, Any]:
        started = time.time()
        try:
            sink = self._sink(target, interactive=interactive)
            if target in ("splunk", "sentinel"):
                result = sink.push(build_records(run, diff, findings_mode))
            elif target in ("sonarqube", "lightrider"):
                result = sink.push(run)
            elif target == "r2":
                summary = dict(run.summary(), scan_id=run.scan_id, host=run.host,
                               generated_unix=run.generated_unix)
                if diff:
                    summary["changes"] = {k: v for k, v in diff.items() if not isinstance(v, (list, dict))}
                result = sink.push(cbom, run.host, run.generated_unix, summary=summary)
            else:
                result = sink.push(cbom, run.host, run.generated_unix)
            item = {"ok": result.ok, "detail": result.detail, "records": result.records,
                    "files": result.files}
        except Exception as exc:  # one broken target must not stop the others
            item = {"ok": False, "detail": f"{type(exc).__name__}: {exc}", "records": 0, "files": []}
        item.update({"target": target, "scan_id": run.scan_id, "at_unix": int(time.time()),
                     "seconds": round(time.time() - started, 1), "mode": findings_mode})
        with self._status_lock:
            status = _read_json(self._integration_status_path()) or {}
            status[target] = item
            _write_private_json(self._integration_status_path(), status)
        return item

    def deliver_after_scan(self, run: Run, diff: Dict[str, Any],
                           cbom: Dict[str, Any]) -> List[Dict[str, Any]]:
        """Send a finished scan to every target with "After every scan" on.
        A target whose last delivery failed gets the full actionable set
        instead of only the changes, so nothing is lost."""
        settings = self.integration_settings()
        status = _read_json(self._integration_status_path()) or {}
        results = []
        for target, values in settings.items():
            if not values.get("auto"):
                continue
            last = status.get(target) or {}
            mode = "changes" if (last.get("ok", True) or not last) else "actionable"
            results.append(self._deliver(target, run, diff, cbom, mode, interactive=False))
        return results

    def send_integrations(self, targets: List[str]) -> Dict[str, Any]:
        """"Migrate": send the latest report to the chosen targets now."""
        targets = [t for t in targets if t in INTEGRATION_DEFAULTS]
        if not targets:
            raise ValueError("Choose at least one destination")
        latest = self.latest_report_dir()
        if latest is None:
            raise RuntimeError("No report yet. Run a scan first.")
        with self.state_lock:
            if self.delivery_job.get("state") == "running":
                return dict(self.delivery_job)
            self.delivery_job = {"state": "running", "targets": targets,
                                 "started_unix": int(time.time()), "results": []}
            snapshot = dict(self.delivery_job)

        def work() -> None:
            results = []
            try:
                run = load_run(latest, exclude_dirs=self._report_excludes())
                diff = self._history().load_diff(run.scan_id)
                cbom = _read_json(latest / "cbom.cdx.json") or build_cbom(run)
                for target in targets:
                    results.append(self._deliver(target, run, diff, cbom, "actionable", interactive=True))
                error = None
            except Exception as exc:  # job boundary
                error = str(exc)
            with self.state_lock:
                self.delivery_job = {"state": "failed" if error else "complete", "targets": targets,
                                     "finished_unix": int(time.time()), "results": results,
                                     "error": error}

        threading.Thread(target=work, daemon=True, name="integrations-send").start()
        return snapshot

    # ------------------------------------------------- key exchange

    def _kex_command(self, arguments: List[str]) -> Dict[str, Any]:
        """Run one key-exchange command of the CLI (spec 6.4). Every
        cryptographic operation runs in the agent; a message the CLI refuses
        is reported as an input error."""
        cli = self._runtime_cli()
        if cli is None:
            raise RuntimeError(_discovery_only_message(
                self._release_manifest(),
                "The key exchange needs the Veloce runtime, which is not "
                "installed in this release."))
        self._packaged_endpoint()
        command = [str(cli), "--json", *arguments]
        try:
            return run_json_command(command, timeout=30)
        except RuntimeError as exc:
            detail = str(exc)
            if "cannot connect" in detail:
                if not self._agent_started_for_retry():
                    raise
                return run_json_command(command, timeout=30)
            # "veloce kex: <op> failed: ..." is an agent failure; any other
            # "veloce kex:" line is the CLI refusing the message it was given.
            if detail.startswith("veloce kex: ") and " failed: " not in detail:
                detail = detail[len("veloce kex: "):]
                raise ValueError(detail[:1].upper() + detail[1:] + ".") from exc
            raise

    @staticmethod
    def _kex_text(message: str, kind: str) -> str:
        text = "".join(str(message).split())
        match = KEX_MESSAGE_PATTERN.fullmatch(text)
        if not match:
            raise ValueError("This text is not a Veloce key-exchange message.")
        if match.group(1) != kind:
            wanted = "public-key" if kind == "PK" else "ciphertext"
            raise ValueError(f"A {wanted} message is expected here.")
        return text

    def kex_state(self) -> Dict[str, Any]:
        with self._kex_lock:
            offer = self._kex_offer
        return {
            "available": self._runtime_cli() is not None,
            "offer": ({name: offer[name] for name in KEX_OFFER_FIELDS}
                      if offer else None),
        }

    def kex_offer(self) -> Dict[str, Any]:
        """Initiator, step 1: a key pair in the agent and the public-key
        message for the other computer. The handle is kept here."""
        self.kex_reset()
        result = self._kex_command(["kex-offer"])
        handle = str(result.get("private_key_handle", ""))
        if not KEX_HANDLE_PATTERN.fullmatch(handle):
            raise RuntimeError("The agent returned no key handle.")
        offer = {name: result.get(name) for name in KEX_OFFER_FIELDS}
        with self._kex_lock:
            self._kex_offer = {"handle": handle, **offer}
        return offer

    def kex_respond(self, message: str) -> Dict[str, Any]:
        """Responder: the ciphertext message and the confirmation code."""
        return self._kex_command(
            ["kex-respond", self._kex_text(message, "PK")])

    def kex_finish(self, message: str) -> Dict[str, Any]:
        """Initiator, step 2: the confirmation code; the key is released."""
        text = self._kex_text(message, "CT")
        with self._kex_lock:
            offer = self._kex_offer
        if not offer:
            raise ValueError("Create a key pair on this computer first.")
        try:
            result = self._kex_command(["kex-finish", offer["handle"], text])
        except RuntimeError as exc:
            if "key handle" not in str(exc):
                raise
            with self._kex_lock:
                self._kex_offer = None
            raise ValueError("The agent no longer holds this key pair. "
                             "Create a new one.") from exc
        with self._kex_lock:
            if self._kex_offer is offer:
                self._kex_offer = None
        return result

    def kex_reset(self) -> Dict[str, Any]:
        """Release the pending key pair, if any."""
        with self._kex_lock:
            offer, self._kex_offer = self._kex_offer, None
        if offer:
            try:
                self._kex_command(["kex-cancel", offer["handle"]])
            except (OSError, RuntimeError, ValueError,
                    subprocess.TimeoutExpired):
                pass
        return {"reset": True}

    def _packaged_endpoint(self) -> Optional[tuple[Path, str, str]]:
        """Return and export the endpoint shared by a packaged agent and CLI."""
        manifest = self._release_manifest()
        if not manifest or manifest.get("mode") != "full-runtime":
            return None
        system = platform.system()
        state = _user_state_dir(system)
        if system == "Windows":
            key = "pipe"
            endpoint = os.environ.setdefault(
                "VELOCE_PIPE", r"\\.\pipe\LightRider.PQC.v1")
        else:
            key = "socket"
            endpoint = os.environ.setdefault(
                "VELOCE_SOCKET", str(state / "agent.sock"))
        return state, key, endpoint

    def _start_packaged_agent(self) -> bool:
        """Start a bundled per-user agent once; never infer success from spawn."""
        if self._bootstrap_attempted:
            return False
        self._bootstrap_attempted = True
        packaged_endpoint = self._packaged_endpoint()
        if packaged_endpoint is None:
            return False
        agent = find_tool("veloce-agent", "VELOCE_AGENT")
        fips_record = load_record("wolfcrypt-fips.build-record.json")
        pqc_record = load_record("veloce-pqc.build-record.json")
        if agent is None or not fips_record or not pqc_record:
            return False
        fips_record_path = Path(str(fips_record.get("_record_path", "")))
        pqc_record_path = Path(str(pqc_record.get("_record_path", "")))
        fips_library = fips_record_path.parent / str(fips_record.get("library", ""))
        pqc_library = pqc_record_path.parent / str(pqc_record.get("library", ""))
        if not fips_library.is_file() or not pqc_library.is_file():
            return False

        state, endpoint_key, endpoint = packaged_endpoint
        state.mkdir(parents=True, exist_ok=True)
        config = {
            endpoint_key: endpoint,
            "fips_lib": str(fips_library.resolve()),
            "fips_record": str(fips_record_path.resolve()),
            "pqc_lib": str(pqc_library.resolve()),
            "pqc_record": str(pqc_record_path.resolve()),
            # One Lightrider API key: the key that enables qSearch also
            # authenticates the agent's cloud-entropy requests.
            "ems": {"mode": "disabled", "endpoint": EMS_ENDPOINT,
                    "policy": "fastest_available", "pubkey_hex": EMS_PUBKEY_HEX,
                    "api_key": self._active_api_key(),
                    "interval_s": 60, "bytes": 64, "entropy_mixin": "off"},
            # rdseed: CPU hardware entropy on x86-64. os-drbg (arm64 only):
            # OS DRBG output, an unvalidated SP 800-90C chain, no strength claim.
            "entropy": {"source": _default_entropy_source()},
        }
        config_path = state / "agent.json"
        config_path.write_text(json.dumps(config, indent=2) + "\n", encoding="utf-8")
        try:
            config_path.chmod(0o600)
        except OSError:
            pass
        log_path = state / "agent.log"
        creationflags = 0
        popen_options: Dict[str, Any] = {"start_new_session": os.name != "nt"}
        if os.name == "nt":
            creationflags = (getattr(subprocess, "CREATE_NO_WINDOW", 0) |
                             getattr(subprocess, "DETACHED_PROCESS", 0))
            popen_options = {"creationflags": creationflags}
        with log_path.open("ab") as log:
            process = subprocess.Popen(
                [str(agent), "--config", str(config_path), "--quiet"],
                stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                **popen_options,
            )
        (state / "agent.pid").write_text(f"{process.pid}\n", encoding="ascii")
        return True

    def _agent_answers(self, cli: Path) -> bool:
        try:
            run_json_command([str(cli), "--json", "status"], timeout=10)
        except (OSError, RuntimeError, subprocess.TimeoutExpired):
            return False
        return True

    def start_agent_at_launch(self, wait_s: float = 10.0) -> bool:
        """Start the packaged agent with the application (full-runtime
        packages only). An agent that already answers is reused. True only
        when the agent answers a status request."""
        if self._packaged_endpoint() is None:
            return False
        cli = self._runtime_cli()
        if cli is None:
            return False
        with self._bootstrap_lock:
            if self._agent_answers(cli):
                return True
            if not self._start_packaged_agent():
                return False
            deadline = time.monotonic() + wait_s
            while time.monotonic() < deadline:
                time.sleep(0.25)
                if self._agent_answers(cli):
                    return True
            return False

    def _agent_started_for_retry(self) -> bool:
        """After a failed CLI call: True when one retry is worthwhile, either
        because this call started the packaged agent or because the launch
        start was in progress and has now finished."""
        if not self._bootstrap_lock.acquire(blocking=False):
            with self._bootstrap_lock:
                return True
        try:
            started = self._start_packaged_agent()
        finally:
            self._bootstrap_lock.release()
        if started:
            time.sleep(1.0)
        return started

    def _runtime_cli(self) -> Optional[Path]:
        """The CLI, when this installation can have an agent to talk to. A
        discovery-only package has none, so the CLI is not started there."""
        manifest = self._release_manifest() or {}
        if manifest.get("mode") == "discovery-only":
            return None
        return find_tool("veloce", "VELOCE_CLI")

    def fips_snapshot(self) -> Dict[str, Any]:
        # Export the packaged endpoint before the first CLI call so a second
        # desktop process reconnects to the existing per-user macOS agent.
        self._packaged_endpoint()
        fips_record = load_record("wolfcrypt-fips.build-record.json")
        pqc_record = load_record("veloce-pqc.build-record.json")
        snapshot: Dict[str, Any] = {
            "live": False,
            "approved_mode": False,
            "state": "unavailable",
            "status": None,
            "version": None,
            "validation": None,
            "fips_record": fips_record,
            "pqc_record": pqc_record,
            "message": _discovery_only_message(
                self._release_manifest(),
                "Veloce native agent is not installed or not running."),
        }
        cli = self._runtime_cli()
        if cli is None:
            return snapshot
        for attempt in range(2):
            try:
                status = run_json_command([str(cli), "--json", "status"])
                version = run_json_command([str(cli), "--json", "version"])
                validation = run_json_command([str(cli), "--json", "validation"])
                break
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
                snapshot["message"] = str(exc)
                if attempt == 0 and self._agent_started_for_retry():
                    continue
                return snapshot
        snapshot.update({
            "live": True,
            "approved_mode": status.get("approved_mode") is True,
            "state": str(status.get("state", "unknown")),
            "status": status,
            "version": version,
            "validation": validation,
            "message": "Live status from the local Veloce agent.",
        })
        return snapshot

    def run_self_test(self) -> Dict[str, Any]:
        cli = self._runtime_cli()
        if cli is None:
            raise RuntimeError("Veloce CLI is not installed in this release")
        return run_json_command([str(cli), "--json", "self-test"], timeout=120)

    def entropy_snapshot(self) -> Dict[str, Any]:
        """Live entropy streaming specs for the desktop entropy page.

        Raw entropy is never read or displayed; this merges the agent's
        provider list (specs + verification counters) with the health view
        (mix-in state, last mix-in)."""
        self._packaged_endpoint()
        snapshot: Dict[str, Any] = {
            "live": False,
            "providers": [],
            "mixin": {"state": "off", "last_mixin": "never"},
            "ems_mode": "disabled",
            "message": _discovery_only_message(
                self._release_manifest(),
                "Veloce native agent is not installed or not running."),
        }
        cli = self._runtime_cli()
        if cli is None:
            return snapshot
        try:
            providers = run_json_command([str(cli), "--json", "entropy"])
            status = run_json_command([str(cli), "--json", "status"])
        except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
            snapshot["message"] = str(exc)
            return snapshot
        ems = status.get("ems") or {}
        mixin = next((p for p in providers.get("providers", [])
                      if p.get("name") == "cloud-entropy-mixin"), {})
        snapshot.update({
            "live": True,
            "providers": providers.get("providers", []),
            "entropy_health": status.get("entropy", {}),
            "mixin": {
                "state": mixin.get("state", ems.get("entropy_mixin", "off")),
                "last_mixin": mixin.get("last_mixin",
                                        ems.get("last_mixin", "never")),
            },
            "ems_mode": ems.get("mode", "disabled"),
            "message": "Live entropy status from the local Veloce agent.",
        })
        return snapshot

    def set_entropy_mixin(self, enabled: bool) -> Dict[str, Any]:
        """Turn the cloud mix-in on or off. Enabling also switches EMS mode on
        when the agent still has it disabled (the shipped default)."""
        cli = self._runtime_cli()
        if cli is None:
            raise RuntimeError("Veloce CLI is not installed in this release")
        try:
            return run_json_command(
                [str(cli), "--json", "mixin", "on" if enabled else "off"])
        except RuntimeError as exc:
            if not enabled or "EMS is disabled" not in str(exc):
                raise
        run_json_command([str(cli), "--json", "ems", "on"])
        return run_json_command([str(cli), "--json", "mixin", "on"])

    def select_directory(self) -> str:
        system = platform.system()
        if system == "Windows":
            command = [
                "powershell.exe", "-NoProfile", "-STA", "-Command",
                "Add-Type -AssemblyName System.Windows.Forms; "
                "$owner=New-Object System.Windows.Forms.Form; "
                "$owner.StartPosition='CenterScreen'; "
                "$owner.Size=New-Object System.Drawing.Size(1,1); "
                "$owner.ShowInTaskbar=$false; "
                "$owner.FormBorderStyle='FixedToolWindow'; "
                "$owner.Opacity=0; $owner.TopMost=$true; "
                "$owner.Show(); $owner.Activate(); "
                "[System.Windows.Forms.Application]::DoEvents(); "
                "$d=New-Object System.Windows.Forms.FolderBrowserDialog; "
                "$d.Description='Choose a folder for qSearch'; "
                "try { if($d.ShowDialog($owner) -eq 'OK'){$d.SelectedPath} } "
                "finally { $d.Dispose(); $owner.Close(); $owner.Dispose() }",
            ]
        elif system == "Darwin":
            command = [
                "osascript", "-e",
                'POSIX path of (choose folder with prompt "Choose a folder for qSearch")',
            ]
        elif shutil.which("zenity"):
            command = ["zenity", "--file-selection", "--directory",
                       "--title=Choose a folder for qSearch"]
        elif shutil.which("kdialog"):
            command = ["kdialog", "--getexistingdirectory", str(Path.home())]
        else:
            raise RuntimeError("No supported graphical folder picker is installed")
        completed = subprocess.run(
            command, capture_output=True, text=True, timeout=300, check=False,
            **_subprocess_kwargs(),
        )
        selected = completed.stdout.strip()
        if completed.returncode != 0 or not selected:
            return ""
        path = Path(selected).expanduser()
        if not path.is_dir():
            raise RuntimeError("The selected folder is not readable")
        return str(path.resolve())

    def open_report(self) -> None:
        output = self.latest_report_dir()
        if output is None:
            raise RuntimeError("No report has been written yet")
        if platform.system() == "Windows":
            os.startfile(str(output))  # type: ignore[attr-defined]
        elif platform.system() == "Darwin":
            subprocess.Popen(["open", str(output)])
        else:
            subprocess.Popen(["xdg-open", str(output)])

    def request_shutdown(self) -> None:
        self.stop_scheduler()
        self.kex_reset()
        if self.server is not None:
            threading.Thread(target=self.server.shutdown, daemon=True).start()


class DesktopHandler(BaseHTTPRequestHandler):
    server_version = "VeloceDesktop/1.0"

    @property
    def service(self) -> DesktopService:
        return getattr(self.server, "service")

    def log_message(self, fmt: str, *args: Any) -> None:
        if os.environ.get("VELOCE_DESKTOP_DEBUG") == "1":
            super().log_message(fmt, *args)

    def _security_headers(self) -> None:
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Security-Policy",
                         "default-src 'self'; script-src 'self'; style-src 'self'; "
                         "img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("X-Frame-Options", "DENY")
        self.send_header("Referrer-Policy", "no-referrer")

    def _send_json(self, value: Any, status: int = HTTPStatus.OK) -> None:
        body = json.dumps(value, separators=(",", ":")).encode("utf-8")
        self.send_response(status)
        self._security_headers()
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _authorized(self) -> bool:
        return secrets.compare_digest(
            self.headers.get("X-Veloce-Token", ""), self.service.token)

    def _read_json(self) -> Dict[str, Any]:
        try:
            length = int(self.headers.get("Content-Length", "0"))
        except ValueError as exc:
            raise ValueError("invalid content length") from exc
        if length < 0 or length > MAX_REQUEST_BYTES:
            raise ValueError("request is too large")
        raw = self.rfile.read(length)
        value = json.loads(raw or b"{}")
        if not isinstance(value, dict):
            raise ValueError("JSON object required")
        return value

    def _serve_static(self, request_path: str) -> None:
        files = {
            "/": ("desktop/static/index.html", "text/html; charset=utf-8"),
            "/index.html": ("desktop/static/index.html", "text/html; charset=utf-8"),
            "/app.js": ("desktop/static/app.js", "application/javascript; charset=utf-8"),
            "/styles.css": ("desktop/static/styles.css", "text/css; charset=utf-8"),
            "/favicon.svg": ("desktop/static/favicon.svg", "image/svg+xml"),
            "/fonts/IBMPlexSans-VariableFont_wdth,wght.woff2":
                ("desktop/static/fonts/IBMPlexSans-VariableFont_wdth,wght.woff2", "font/woff2"),
            "/fonts/ScienceGothic-VariableFont_CTRS,slnt,wdth,wght.woff2":
                ("desktop/static/fonts/ScienceGothic-VariableFont_CTRS,slnt,wdth,wght.woff2", "font/woff2"),
            "/fonts/IBMPlexMono-Regular.woff2":
                ("desktop/static/fonts/IBMPlexMono-Regular.woff2", "font/woff2"),
        }
        item = files.get(request_path)
        if item is None:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        relative, content_type = item
        try:
            body = (_bundle_root() / relative).read_bytes()
        except OSError:
            self.send_error(HTTPStatus.NOT_FOUND)
            return
        self.send_response(HTTPStatus.OK)
        self._security_headers()
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        parsed = urlparse(self.path)
        if not parsed.path.startswith("/api/"):
            self._serve_static(parsed.path)
            return
        if not self._authorized():
            self._send_json({"error": "unauthorized"}, HTTPStatus.FORBIDDEN)
            return
        try:
            if parsed.path == "/api/platform":
                self._send_json(self.service.platform_info())
            elif parsed.path == "/api/fips":
                self._send_json(self.service.fips_snapshot())
            elif parsed.path == "/api/entropy":
                self._send_json(self.service.entropy_snapshot())
            elif parsed.path == "/api/kex/state":
                self._send_json(self.service.kex_state())
            elif parsed.path == "/api/license":
                self._send_json(self.service.license_status())
            elif parsed.path == "/api/qsearch/overview":
                self._send_json(self.service.qsearch_overview())
            elif parsed.path == "/api/integrations":
                self._send_json(self.service.integrations_state())
            else:
                self._send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)

    def do_POST(self) -> None:  # noqa: N802 - BaseHTTPRequestHandler API
        parsed = urlparse(self.path)
        if not self._authorized():
            self._send_json({"error": "unauthorized"}, HTTPStatus.FORBIDDEN)
            return
        try:
            data = self._read_json()
            if parsed.path == "/api/fips/self-test":
                self._send_json(self.service.run_self_test())
            elif parsed.path == "/api/entropy/mixin":
                enabled = data.get("enabled")
                if not isinstance(enabled, bool):
                    raise ValueError("enabled must be true or false")
                self._send_json(self.service.set_entropy_mixin(enabled))
            elif parsed.path == "/api/qsearch/select-directory":
                self._send_json({"path": self.service.select_directory()})
            elif parsed.path == "/api/license":
                self._send_json(self.service.activate_license(
                    str(data.get("api_key", ""))))
            elif parsed.path == "/api/license/remove":
                self._send_json(self.service.remove_license())
            elif parsed.path == "/api/license/check":
                self._send_json(self.service.refresh_license(force=True))
            elif parsed.path == "/api/qsearch/rescan":
                self._send_json(self.service.start_discovery("manual"),
                                HTTPStatus.ACCEPTED)
            elif parsed.path == "/api/qsearch/keep-reports":
                self._send_json(self.service.set_keep_reports(data.get("count")))
            elif parsed.path == "/api/qsearch/skip-folders":
                self._send_json({"skip_folders": self.service.set_skip_folder(
                    str(data.get("action", "")), str(data.get("path", "")))})
            elif parsed.path == "/api/qsearch/folders":
                self._send_json({"watch_folders": self.service.set_watch_folder(
                    str(data.get("action", "")), str(data.get("path", "")))})
            elif parsed.path == "/api/qsearch/endpoints":
                self._send_json(self.service.set_tls_endpoint(
                    str(data.get("action", "")), str(data.get("endpoint", ""))))
            elif parsed.path == "/api/network/settings":
                self._send_json(self.service.set_network_settings(
                    data.get("targets") if "targets" in data else None,
                    data.get("ports") if "ports" in data else None,
                    data.get("with_scan") if "with_scan" in data else None,
                    data.get("own") if "own" in data else None))
            elif parsed.path == "/api/network/scan":
                self._send_json(self.service.start_network_scan(), HTTPStatus.ACCEPTED)
            elif parsed.path == "/api/network/capture":
                self._send_json(self.service.start_capture(data.get("seconds")), HTTPStatus.ACCEPTED)
            elif parsed.path == "/api/network/analyze":
                self._send_json(self.service.analyze_capture_file(str(data.get("path", ""))),
                                HTTPStatus.ACCEPTED)
            elif parsed.path == "/api/network/select-file":
                self._send_json({"path": self.service.select_capture_file()})
            elif parsed.path == "/api/network/stop":
                self._send_json(self.service.stop_network())
            elif parsed.path == "/api/network/clear":
                self._send_json(self.service.clear_network(str(data.get("which", ""))))
            elif parsed.path == "/api/qsearch/tls-check":
                self._send_json(self.service.check_tls_now())
            elif parsed.path == "/api/qsearch/tls-trust":
                self._send_json(self.service.set_tls_trust(
                    data.get("ca_file") if "ca_file" in data else None,
                    data.get("profile") if "profile" in data else None))
            elif parsed.path == "/api/qsearch/stop":
                self._send_json(self.service.stop_discovery())
            elif parsed.path == "/api/qsearch/schedule":
                self._send_json(self.service.set_scan_schedule(
                    data.get("enabled"), data.get("every"), data.get("unit")))
            elif parsed.path == "/api/qsearch/wake":
                self._send_json(self.service.set_scan_wake(data.get("enabled")))
            elif parsed.path == "/api/integrations/save":
                secret = data.get("secret")
                self._send_json(self.service.save_integration(
                    str(data.get("target", "")), data.get("settings", {}) or {},
                    secret=str(secret) if isinstance(secret, str) else None,
                    clear_secret=data.get("clear_secret") is True))
            elif parsed.path == "/api/integrations/test":
                self._send_json(self.service.test_integration(str(data.get("target", ""))))
            elif parsed.path == "/api/integrations/send":
                targets = data.get("targets", [])
                if not isinstance(targets, list):
                    raise ValueError("targets must be a list")
                self._send_json(self.service.send_integrations([str(t) for t in targets]),
                                HTTPStatus.ACCEPTED)
            elif parsed.path == "/api/qsearch/open-report":
                self.service.open_report()
                self._send_json({"opened": True})
            elif parsed.path == "/api/kex/offer":
                self._send_json(self.service.kex_offer())
            elif parsed.path == "/api/kex/respond":
                self._send_json(self.service.kex_respond(
                    str(data.get("message", ""))))
            elif parsed.path == "/api/kex/finish":
                self._send_json(self.service.kex_finish(
                    str(data.get("message", ""))))
            elif parsed.path == "/api/kex/reset":
                self._send_json(self.service.kex_reset())
            elif parsed.path == "/api/shutdown":
                self._send_json({"stopping": True})
                self.service.request_shutdown()
            else:
                self._send_json({"error": "not found"}, HTTPStatus.NOT_FOUND)
        except (ValueError, json.JSONDecodeError) as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.BAD_REQUEST)
        except Exception as exc:
            self._send_json({"error": str(exc)}, HTTPStatus.INTERNAL_SERVER_ERROR)


def app_window_command(url: str, system: Optional[str] = None) -> Optional[List[str]]:
    """Command that shows the page in its own application window (no tabs,
    no address bar) using a Chromium browser already on the computer:
    Microsoft Edge on Windows, Chrome or Edge elsewhere. None when no such
    browser is found; the caller then uses the default browser."""
    system = system or platform.system()
    candidates: List[Path] = []
    if system == "Windows":
        for variable in ("ProgramFiles(x86)", "ProgramFiles", "LocalAppData"):
            root = os.environ.get(variable)
            if root:
                candidates.append(Path(root) / "Microsoft" / "Edge" / "Application" / "msedge.exe")
                candidates.append(Path(root) / "Google" / "Chrome" / "Application" / "chrome.exe")
    elif system == "Darwin":
        candidates = [
            Path("/Applications/Google Chrome.app/Contents/MacOS/Google Chrome"),
            Path("/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge"),
        ]
    else:
        for name in ("google-chrome", "chromium", "chromium-browser", "microsoft-edge"):
            found = shutil.which(name)
            if found:
                candidates.append(Path(found))
    for candidate in candidates:
        if candidate.is_file():
            return [str(candidate), f"--app={url}", "--window-size=1180,860"]
    return None


def open_interface(url: str, use_window: bool = True) -> str:
    """Show the interface: an application window when possible, otherwise a
    tab of the default browser. Returns which one was used."""
    command = app_window_command(url) if use_window else None
    if command:
        try:
            subprocess.Popen(command, stdin=subprocess.DEVNULL,
                             stdout=subprocess.DEVNULL,
                             stderr=subprocess.DEVNULL)
            return "window"
        except OSError:
            pass
    webbrowser.open(url)
    return "browser"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-browser", action="store_true",
                        help="start the local UI server without opening a browser")
    parser.add_argument("--browser-tab", action="store_true",
                        help="open a tab of the default browser instead of "
                             "an application window")
    parser.add_argument("--port", type=int, default=0,
                        help="loopback port; 0 chooses an available port")
    parser.add_argument("--scan-once", action="store_true",
                        help="run one qSearch scan with the saved scope and "
                             "deliveries, then exit (used by the scan schedule)")
    parser.add_argument("--force", action="store_true",
                        help="with --scan-once: scan even if a scan finished recently")
    parser.add_argument("--verify-cbom", metavar="FILE",
                        help="check the signatures of a CBOM Veloce signed, then exit "
                             "(0 valid, 1 invalid or unsigned, 3 not checkable here)")
    args = parser.parse_args()
    if args.verify_cbom:
        return signing.main([args.verify_cbom])
    if args.scan_once:
        return DesktopService("scheduled").scan_once(force=args.force)

    token = secrets.token_urlsafe(32)
    service = DesktopService(token)
    server = ThreadingHTTPServer(("127.0.0.1", args.port), DesktopHandler)
    setattr(server, "service", service)
    service.server = server
    port = server.server_address[1]
    url = f"http://127.0.0.1:{port}/?token={token}"
    # A scan that is due starts at launch when a key is already active; the
    # stored key is re-checked in the background when a check is due. The
    # scheduler then keeps the scan schedule while this process runs.
    service.qsearch_overview()
    # The in-app timer covers the schedule while the window is open; the
    # background task (registered when the schedule is chosen) covers the
    # time it is closed. Both take the same scan lock.
    service.start_scheduler()
    threading.Thread(target=service.ensure_background_task, daemon=True,
                     name="schedule-check").start()
    # The packaged agent starts with the application, not at the first
    # dashboard request. A discovery-only package has no agent to start.
    threading.Thread(target=service.start_agent_at_launch, daemon=True,
                     name="agent-launch").start()
    if not args.no_browser:
        threading.Timer(
            0.25, lambda: open_interface(url, not args.browser_tab)).start()
    # A terminal session (a release bundle, WSL, SSH) also gets the address,
    # so the page can be opened by hand when no window appears. A packaged
    # windowed application has no standard output.
    if sys.stdout is not None:
        try:
            print(url, flush=True)
        except OSError:
            pass
    try:
        server.serve_forever(poll_interval=0.25)
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
