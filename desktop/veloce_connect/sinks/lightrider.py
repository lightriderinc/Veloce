"""Light Rider PQC platform: the scan on the user's Dashboard.

POSTs the scan to {url}/api/veloce/qsearch with the user's Light Rider API key
(Authorization: Bearer lr_live_...). The platform asks Light Rider Cloud who
owns the key and stores the scan under that account; the Dashboard shows it
like an online qSearch scan. Body: JSON "lightrider-qsearch-upload/1",
gzip-compressed (a whole computer can have tens of thousands of findings).

Findings are qSearch's own fields; comments and documentation (confidence
"low") are listed there but not counted, as on the online page.
"""

from __future__ import annotations

import json
import time
from typing import Any, Dict, List

from ..http import HttpClient, HttpError
from ..model import Finding, Run
from . import PushResult

UPLOAD_FORMAT = "lightrider-qsearch-upload/1"
DEFAULT_URL = "https://pqc.lightriderinc.com"
MAX_FINDINGS = 25_000          # the platform's limit per scan
MAX_MENTIONS = 2_000           # mentions are context; counted findings go first
PLATFORM_KEY_PREFIXES = ("lr_live_", "lr_test_")


def _raw(f: Finding) -> Dict[str, Any]:
    """A finding as qSearch writes it in findings.json."""
    return {
        "algorithm": f.algorithm,
        "classification": f.classification,
        "risk": f.risk,
        "asset": f.asset,
        "source_of_evidence": f.evidence,
        "detail": f.detail,
        "cryptographic_service": f.service,
        "provenance": f.provenance,
        "confidence": f.confidence,
    }


def upload_body(run: Run, client: str) -> Dict[str, Any]:
    counted: List[Finding] = list(run.findings)
    room = max(0, MAX_FINDINGS - len(counted))
    findings = [_raw(f) for f in counted[:MAX_FINDINGS]]
    findings += [_raw(m) for m in run.mentions[:min(MAX_MENTIONS, room)]]
    return {
        "format": UPLOAD_FORMAT,
        "source": "veloce-desktop",
        "client": client,
        "project": run.host,
        "host": run.host,
        "scanned_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(run.generated_unix)),
        "scanner": f"qSearch {run.tool_version}" if run.tool_version else "qSearch",
        "files_scanned": run.files_scanned,
        "findings": findings,
        "omitted": {
            "findings": max(0, len(counted) - MAX_FINDINGS),
            "mentions": max(0, len(run.mentions) - min(MAX_MENTIONS, room)),
        },
    }


class LightriderPlatformSink:
    name = "lightrider"

    def __init__(self, api_key: str, url: str = DEFAULT_URL, client_name: str = "Veloce Desktop",
                 client: HttpClient = None):
        if not api_key:
            raise ValueError("Activate a Light Rider Cloud API key (lr_live_...) on the qSearch page first")
        if not api_key.startswith(PLATFORM_KEY_PREFIXES):
            raise ValueError("The PQC platform needs your Light Rider Cloud API key (lr_live_...), "
                             "from cloud.lightriderinc.com/settings/api-keys. The active key is a different kind.")
        if not url.lower().startswith(("https://", "http://")):
            raise ValueError("The platform address must start with https://")
        self.key = api_key
        self.base = url.rstrip("/")
        self.client_name = client_name
        self.client = client or HttpClient()

    def _headers(self) -> Dict[str, str]:
        return {"Authorization": f"Bearer {self.key}", "Content-Type": "application/json"}

    def test(self) -> PushResult:
        try:
            self.client.request("POST", f"{self.base}/api/veloce/qsearch?check=1",
                                headers=self._headers(), body=b"{}", ok=(200,))
        except HttpError as exc:
            return PushResult(self.name, False, detail=_explain(exc))
        return PushResult(self.name, True, detail="The PQC platform accepted your API key")

    def push(self, run: Run) -> PushResult:
        body = upload_body(run, self.client_name)
        data = json.dumps(body, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        try:
            response = self.client.request("POST", f"{self.base}/api/veloce/qsearch",
                                           headers=self._headers(), body=data, gzip_body=True, ok=(201,))
        except HttpError as exc:
            return PushResult(self.name, False, detail=_explain(exc))
        info = response.json() or {}
        sent = len(body["findings"])
        detail = f"{sent} findings on your Dashboard"
        if body["omitted"]["findings"] or body["omitted"]["mentions"]:
            detail += (f" ({body['omitted']['findings']} findings and "
                       f"{body['omitted']['mentions']} mentions over the limit not sent)")
        return PushResult(self.name, True, records=sent, batches=1, detail=detail,
                          files=[info["url"]] if info.get("url") else [])


def _explain(exc: HttpError) -> str:
    message = ""
    try:
        message = (json.loads(exc.body) or {}).get("error", "") if exc.body else ""
    except (ValueError, AttributeError):
        message = ""
    if exc.status == 401:
        return message or "The PQC platform does not accept this API key (rotated or revoked?)"
    if exc.status == 413:
        return message or "The scan is too large for one upload"
    if exc.status == 429:
        return message or "Too many uploads; the next scan will try again"
    if exc.status == 503:
        return message or "The PQC platform cannot check API keys right now"
    return (message or str(exc))[:300]
