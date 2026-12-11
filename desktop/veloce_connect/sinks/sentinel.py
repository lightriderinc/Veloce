"""Microsoft Sentinel through the Azure Monitor Logs Ingestion API.

Data lands in the custom table VeloceQSearch_CL of the Log Analytics
workspace Sentinel runs on. deploy/sentinel/ holds the ARM template that
creates the table and the data collection rule (DCR), and the setup steps.

Authentication is an Entra ID app registration (client credentials) that
holds the "Monitoring Metrics Publisher" role on the DCR. Azure Government
(cloud = "usgov") uses login.microsoftonline.us and monitor.azure.us.
"""

from __future__ import annotations

import json
import time
import urllib.parse
from typing import Any, Dict, Iterable, Optional

from ..http import HttpClient, HttpError
from ..records import iso
from . import PushResult, batched

API_VERSION = "2023-01-01"
DEFAULT_STREAM = "Custom-VeloceQSearch"
# The API takes at most 1 MB per call; stay well under it.
MAX_BATCH_BYTES = 900 * 1024

CLOUDS = {
    "public": {"authority": "https://login.microsoftonline.com", "scope": "https://monitor.azure.com//.default"},
    "usgov": {"authority": "https://login.microsoftonline.us", "scope": "https://monitor.azure.us//.default"},
    "china": {"authority": "https://login.chinacloudapi.cn", "scope": "https://monitor.azure.cn//.default"},
}

# Columns of VeloceQSearch_CL (must match deploy/sentinel/veloce-sentinel.json).
COLUMNS = {
    "TimeGenerated": "datetime",
    "RecordType": "string",
    "ScanId": "string",
    "Host": "string",
    "Algorithm": "string",
    "Classification": "string",
    "Risk": "string",
    "Priority": "string",
    "Target": "string",
    "Service": "string",
    "Location": "string",
    "Line": "int",
    "Occurrences": "int",
    "FindingId": "string",
    "Change": "string",
    "ReadinessPercent": "int",
    "QuantumVulnerable": "int",
    "PqcReady": "int",
    "Details": "dynamic",
}


def to_row(record: Dict[str, Any]) -> Dict[str, Any]:
    kind = record.get("record_type", "")
    row: Dict[str, Any] = {
        "TimeGenerated": iso(record.get("time") or int(time.time())),
        "RecordType": kind,
        "ScanId": record.get("scan_id", ""),
        "Host": record.get("host", ""),
    }
    if kind == "scan":
        row.update(
            {
                "ReadinessPercent": int(record.get("readiness_percent", 0)),
                "QuantumVulnerable": int(record.get("quantum_vulnerable", 0)),
                "PqcReady": int(record.get("pqc_ready", 0)),
                "Details": {k: v for k, v in record.items() if k not in ("record_type", "scan_id", "host", "time")},
            }
        )
        return row
    row.update(
        {
            "Algorithm": record.get("algorithm", ""),
            "Classification": record.get("classification", ""),
            "Risk": record.get("risk", ""),
            "Priority": record.get("priority", ""),
            "Target": record.get("target", ""),
            "Service": record.get("service", "") or "; ".join(record.get("services", []) or []),
            "Location": record.get("location", ""),
            "FindingId": record.get("finding_id", ""),
            "Change": record.get("change", ""),
        }
    )
    if record.get("line") is not None:
        row["Line"] = int(record["line"])
    if kind == "asset":
        row["Occurrences"] = int(record.get("occurrences", 0))
    extra = {k: record[k] for k in ("provenance", "confidence", "collector", "detail", "asset_type") if record.get(k)}
    if extra:
        row["Details"] = extra
    return row


class SentinelSink:
    name = "sentinel"

    def __init__(
        self,
        tenant_id: str,
        client_id: str,
        client_secret: str,
        ingestion_endpoint: str,
        dcr_immutable_id: str,
        stream_name: str = DEFAULT_STREAM,
        cloud: str = "public",
        verify_tls: bool = True,
        ca_file: Optional[str] = None,
        authority_override: Optional[str] = None,
        client: Optional[HttpClient] = None,
    ):
        missing = [n for n, v in (("tenant_id", tenant_id), ("client_id", client_id), ("ingestion_endpoint", ingestion_endpoint),
                                  ("dcr_immutable_id", dcr_immutable_id)) if not v]
        if missing:
            raise ValueError("sentinel settings missing: " + ", ".join(missing))
        if not client_secret:
            raise ValueError("the Sentinel client secret is empty; set the environment variable named in sentinel.client_secret_env")
        if cloud not in CLOUDS:
            raise ValueError(f"sentinel.cloud must be one of {', '.join(CLOUDS)}")
        self.tenant_id = tenant_id
        self.client_id = client_id
        self.client_secret = client_secret
        self.endpoint = ingestion_endpoint.rstrip("/")
        self.dcr = dcr_immutable_id
        self.stream = stream_name
        self.authority = (authority_override or CLOUDS[cloud]["authority"]).rstrip("/")
        self.scope = CLOUDS[cloud]["scope"]
        self.client = client or HttpClient(verify_tls=verify_tls, ca_file=ca_file)
        self._token: Optional[str] = None
        self._token_expires = 0.0

    def _access_token(self) -> str:
        if self._token and time.time() < self._token_expires - 300:
            return self._token
        form = urllib.parse.urlencode(
            {
                "grant_type": "client_credentials",
                "client_id": self.client_id,
                "client_secret": self.client_secret,
                "scope": self.scope,
            }
        ).encode("ascii")
        response = self.client.request(
            "POST",
            f"{self.authority}/{urllib.parse.quote(self.tenant_id)}/oauth2/v2.0/token",
            headers={"Content-Type": "application/x-www-form-urlencoded"},
            body=form,
            ok=(200,),
        )
        reply = response.json() or {}
        token = reply.get("access_token")
        if not token:
            raise HttpError("Entra ID returned no access_token", response.status)
        self._token = token
        self._token_expires = time.time() + int(reply.get("expires_in", 3600))
        return token

    def _ingest_url(self) -> str:
        return (
            f"{self.endpoint}/dataCollectionRules/{urllib.parse.quote(self.dcr)}"
            f"/streams/{urllib.parse.quote(self.stream)}?api-version={API_VERSION}"
        )

    def _post(self, rows: list) -> None:
        body = b"[" + b",".join(rows) + b"]"
        self.client.request(
            "POST",
            self._ingest_url(),
            headers={"Authorization": f"Bearer {self._access_token()}", "Content-Type": "application/json"},
            body=body,
            gzip_body=True,
            ok=(200, 204),
        )

    def test(self) -> PushResult:
        try:
            self._access_token()
            row = to_row({"record_type": "connection_test", "time": int(time.time()), "scan_id": "connection-test"})
            self._post([json.dumps(row).encode("utf-8")])
        except HttpError as exc:
            return PushResult(self.name, False, detail=_explain(exc))
        return PushResult(self.name, True, 1, 1, "token issued; DCR accepted a test row")

    def push(self, records: Iterable[Dict[str, Any]]) -> PushResult:
        sent = batches = 0
        try:
            rows = (json.dumps(to_row(r), separators=(",", ":"), ensure_ascii=False).encode("utf-8") for r in records)
            for batch in batched(rows, MAX_BATCH_BYTES - 2):
                self._post(batch)
                sent += len(batch)
                batches += 1
        except HttpError as exc:
            return PushResult(self.name, False, sent, batches, _explain(exc))
        return PushResult(self.name, True, sent, batches, f"{sent} rows in {batches} call(s) to {self.stream}")


def _explain(exc: HttpError) -> str:
    body = exc.body or ""
    if exc.status == 400 and "AADSTS" in body:
        return f"{exc} (Entra ID rejected the tenant, client ID or secret)"
    if exc.status == 401:
        return f"{exc} (token not accepted; check the cloud setting matches the tenant)"
    if exc.status == 403:
        return f"{exc} (the app needs the Monitoring Metrics Publisher role on the DCR; role assignments take up to 30 minutes)"
    if exc.status == 404:
        return f"{exc} (check the DCR immutable ID, stream name and ingestion endpoint)"
    if exc.status == 413:
        return f"{exc} (batch over the 1 MB limit)"
    return str(exc)
