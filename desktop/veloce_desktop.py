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
from typing import Any, Dict, List, Optional, Tuple
from urllib.parse import urlparse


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
# Automatic discovery (spec 4.8): at launch, then daily while the app runs.
# Scan schedule (spec 4.8): how often automatic discovery repeats. The client
# sets the interval; these are the default and the accepted range.
SCHEDULE_UNITS = {"minutes": 60, "hours": 3600, "days": 86400, "weeks": 604800}
SCHEDULE_DEFAULT = {"enabled": True, "every": 24, "unit": "hours"}
SCHEDULE_MIN_SECONDS = 15 * 60
SCHEDULE_MAX_SECONDS = 366 * 86400
SCHEDULER_TICK_SECONDS = 30.0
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


def load_report(report_dir: Path) -> Dict[str, Any]:
    """Build the page model from one qSearch report directory (spec 4.8)."""
    findings = _read_json(report_dir / "findings.json")
    evaluation = _read_json(report_dir / "evaluation.json")
    if findings is None or evaluation is None:
        raise RuntimeError("the qSearch report is incomplete")
    result = summarize_findings(findings)
    assets = [a for a in evaluation.get("assets", []) if isinstance(a, dict)]
    cbom = _read_json(report_dir / "cbom.cdx.json") or {}
    inventory = _read_json(report_dir / "m2302-inventory.json") or {}
    result.update({
        "generated_unix": int(findings.get("generated_unix", 0) or 0),
        "tool_version": str(findings.get("tool_version", "")),
        "evaluation": {
            "counts": evaluation.get("counts", {}),
            "priorities": evaluation.get("priorities", {}),
            "readiness_percent": evaluation.get("readiness_percent"),
            "readiness_basis": str(evaluation.get("readiness_basis", "")),
            "rule_version": str(evaluation.get("rule_version", "")),
        },
        "assets": [{
            "name": str(a.get("name", "")),
            "asset_type": str(a.get("asset_type", "")),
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
        "blind_spots": [
            {"asset": str(b.get("asset", "")),
             "limitation": str(b.get("limitation", ""))}
            for b in evaluation.get("blind_spots", []) if isinstance(b, dict)],
        "runtime_records": summarize_runtime_records(findings),
        "cbom": {
            "format": str(cbom.get("bomFormat", "")),
            "spec_version": str(cbom.get("specVersion", "")),
            "components": len(cbom.get("components", []) or []),
        },
        "m2302_entries": len(inventory.get("entries", []) or []),
        "outputs": [name for name in REPORT_FILES
                    if (report_dir / name).is_file()],
        "output": str(report_dir),
    })
    return result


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
        # Key exchange (spec 6.4): the pending key pair of this computer when
        # it acts as initiator. The handle stays in this process.
        self._kex_lock = threading.Lock()
        self._kex_offer: Optional[Dict[str, Any]] = None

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
        return self.report_root() / "automatic"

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

    def scan_schedule(self) -> Dict[str, Any]:
        """The stored scan schedule; anything unreadable is the default."""
        stored = (_read_json(self._settings_path()) or {}).get("scan_schedule")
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
        settings = _read_json(self._settings_path()) or {}
        settings["scan_schedule"] = {
            "enabled": enabled, "every": every, "unit": unit}
        _write_private_json(self._settings_path(), settings)
        # A shorter interval can make a scan due at once.
        self.maybe_auto_discover()
        return self._schedule_view()

    def _schedule_view(self) -> Dict[str, Any]:
        """The schedule with the time of the next automatic scan."""
        schedule = self.scan_schedule()
        with self.state_lock:
            completed = self.discovery.get("completed_at") or 0
        schedule["next_due_unix"] = (
            int(completed + schedule["interval_seconds"])
            if schedule["enabled"] and completed else 0)
        return schedule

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

    def _load_cached_result(self) -> None:
        """Show the previous automatic report at launch while a new run starts."""
        with self.state_lock:
            if self._cache_loaded:
                return
            self._cache_loaded = True
        try:
            result = load_report(self.automatic_report_dir())
        except (RuntimeError, OSError, ValueError):
            return
        with self.state_lock:
            if self.discovery_result is None:
                self.discovery_result = result
                if self.discovery["state"] == "idle":
                    self.discovery["completed_at"] = (
                        result.get("generated_unix") or None)

    def start_discovery(self, trigger: str) -> Dict[str, Any]:
        """Start one automatic qSearch run unless one is already running."""
        if not self.license_status()["qsearch_enabled"]:
            raise RuntimeError("qSearch is locked until a Lightrider API key "
                               "is active")
        qsearch = find_tool("qsearch", "VELOCE_QSEARCH")
        if qsearch is None:
            raise RuntimeError("qSearch executable is not installed in this release")
        with self.state_lock:
            if self.discovery["state"] == "running":
                return dict(self.discovery)
            self.discovery = {
                "state": "running", "trigger": trigger,
                "started_at": time.time(), "completed_at": None,
                "error": None, "skipped_folders": []}
            snapshot = dict(self.discovery)
        threading.Thread(target=self._run_discovery, args=(qsearch,),
                         daemon=True, name="qsearch-auto").start()
        return snapshot

    def maybe_auto_discover(self, trigger: str = "") -> None:
        """Run discovery when it is due: on activation, when the watched
        folders change, when no report exists yet, and when the scan schedule
        says so. A scan that came due while the application was closed runs
        at the next launch."""
        if not self.license_status()["qsearch_enabled"]:
            return
        if find_tool("qsearch", "VELOCE_QSEARCH") is None:
            return
        self._load_cached_result()  # the previous report dates the next scan
        with self.state_lock:
            if self.discovery["state"] == "running":
                # A folder change during a run is picked up by one more run.
                self._rescan_pending = trigger == "folders" or self._rescan_pending
                return
            completed = self.discovery.get("completed_at") or 0
            schedule = self.scan_schedule()
            now = time.time()
            if trigger in ("activation", "folders"):
                reason = trigger
            elif not schedule["enabled"]:
                return
            elif not completed:
                reason = "first"
            elif (now - completed >= schedule["interval_seconds"]
                  or completed > now + 60):  # the clock was set back
                reason = "schedule"
            else:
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

    def _run_discovery(self, qsearch: Path) -> None:
        final = self.automatic_report_dir()
        staging = final.with_name(f".automatic-{uuid.uuid4().hex[:8]}")
        skipped: List[str] = []
        error: Optional[str] = None
        result: Optional[Dict[str, Any]] = None
        try:
            staging.mkdir(parents=True, exist_ok=True)
            command = [str(qsearch), "auto", "--out", str(staging), "--quiet"]
            for folder in self.watch_folders():
                if Path(folder).is_dir():
                    command += ["--root", folder]
                else:
                    skipped.append(folder)
            # Manually collected OMB M-23-02 items, when the client keeps
            # them in this file (docs/cisa-acdi-alignment.md).
            profile = self.report_root() / "inventory-profile.json"
            if profile.is_file():
                command += ["--inventory-profile", str(profile)]
            agent_cbom = self._agent_cbom_file(staging)
            if agent_cbom is not None:
                command += ["--merge-agent-cbom", str(agent_cbom)]
            try:
                completed = subprocess.run(
                    command, capture_output=True, text=True, check=False,
                    **_subprocess_kwargs())
            except OSError as exc:
                raise launch_error(exc, qsearch.name) from exc
            finally:
                if agent_cbom is not None:
                    agent_cbom.unlink(missing_ok=True)
            if completed.returncode != 0:
                detail = completed.stderr.strip() or completed.stdout.strip()
                raise RuntimeError(detail or f"qSearch exited {completed.returncode}")
            load_report(staging)  # refuse to publish an incomplete report
            # Replace the previous automatic report, which this method wrote.
            if (final / "qsearch-run.log").is_file():
                shutil.rmtree(final)
            elif final.exists():
                raise RuntimeError(f"{final} exists and is not a qSearch report")
            staging.rename(final)
            result = load_report(final)
        except Exception as exc:  # background job boundary
            error = str(exc)
            shutil.rmtree(staging, ignore_errors=True)
        with self.state_lock:
            if result is not None:
                self.discovery_result = result
            self.discovery.update({
                "state": "failed" if error else "complete",
                "completed_at": time.time(), "error": error,
                "skipped_folders": skipped})
            pending, self._rescan_pending = self._rescan_pending, False
        if pending:
            self.maybe_auto_discover("folders")

    def qsearch_overview(self) -> Dict[str, Any]:
        """Everything the qSearch page shows; starts due work as a side effect."""
        self._refresh_license_async()
        license_status = self.license_status()
        enabled = license_status["qsearch_enabled"]
        if enabled:
            self.maybe_auto_discover()
        with self.state_lock:
            discovery = dict(self.discovery)
            result = self.discovery_result if enabled else None
        schedule = self._schedule_view()
        discovery["next_due_unix"] = schedule["next_due_unix"]
        return {
            "license": license_status,
            "schedule": schedule,
            "qsearch_available":
                find_tool("qsearch", "VELOCE_QSEARCH") is not None,
            "discovery": discovery,
            "watch_folders": self.watch_folders() if enabled else [],
            "result": result,
        }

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
        output = self.automatic_report_dir()
        if not (output / "qsearch-run.log").is_file():
            raise RuntimeError("No automatic report has been written yet")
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
            elif parsed.path == "/api/qsearch/folders":
                self._send_json({"watch_folders": self.service.set_watch_folder(
                    str(data.get("action", "")), str(data.get("path", "")))})
            elif parsed.path == "/api/qsearch/schedule":
                self._send_json(self.service.set_scan_schedule(
                    data.get("enabled"), data.get("every"), data.get("unit")))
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
    args = parser.parse_args()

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
    service.start_scheduler()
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
