"""Splunk HTTP Event Collector (HEC).

Sends one Splunk event per record to /services/collector/event, batched.
Sourcetypes: veloce:qsearch:scan, :asset, :finding, :change.

Example searches:
  index=<idx> sourcetype="veloce:qsearch:scan" | timechart latest(readiness_percent) by host
  index=<idx> sourcetype="veloce:qsearch:change" change=new classification=quantum-vulnerable
"""

from __future__ import annotations

import json
import socket
import time
from typing import Any, Dict, Iterable, Optional

from ..http import HttpClient, HttpError
from . import PushResult, batched

SOURCE = "veloce:qsearch"


class SplunkHecSink:
    name = "splunk"

    def __init__(
        self,
        url: str,
        token: str,
        index: Optional[str] = None,
        verify_tls: bool = True,
        ca_file: Optional[str] = None,
        max_batch_bytes: int = 512 * 1024,
        client: Optional[HttpClient] = None,
    ):
        if not url:
            raise ValueError("splunk.url is required (for example https://splunk.example.mil:8088)")
        if not token:
            raise ValueError("the Splunk HEC token is empty; set the environment variable named in splunk.token_env")
        self.base = url.rstrip("/")
        for suffix in ("/services/collector/event", "/services/collector"):
            if self.base.endswith(suffix):
                self.base = self.base[: -len(suffix)]
        self.token = token
        self.index = index or None
        self.max_batch_bytes = max_batch_bytes
        self.client = client or HttpClient(verify_tls=verify_tls, ca_file=ca_file)

    def _headers(self) -> Dict[str, str]:
        return {"Authorization": f"Splunk {self.token}", "Content-Type": "application/json"}

    def _event(self, record: Dict[str, Any]) -> bytes:
        # HEC rejects the whole batch ("Invalid data format", code 6) when a
        # metadata field such as host is null, so every one is always a string.
        event = {
            "time": record.get("time") or int(time.time()),
            "host": str(record.get("host") or socket.gethostname()),
            "source": SOURCE,
            "sourcetype": f"{SOURCE}:{record.get('record_type', 'event')}",
            # host and time travel as HEC metadata only: a copy in the event
            # makes Splunk show every host twice (indexed and extracted).
            "event": {k: v for k, v in record.items() if k not in ("time", "host") and v is not None},
        }
        if self.index:
            event["index"] = self.index
        return (json.dumps(event, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")

    def test(self) -> PushResult:
        try:
            health = self.client.request("GET", f"{self.base}/services/collector/health", ok=(200,))
            self.client.request(
                "POST",
                f"{self.base}/services/collector/event",
                headers=self._headers(),
                body=self._event({"record_type": "connection_test", "message": "veloce-connect connection test"}),
                ok=(200,),
            )
        except HttpError as exc:
            return PushResult(self.name, False, detail=_explain(exc))
        return PushResult(self.name, True, records=1, batches=1, detail=f"HEC healthy ({health.text.strip()[:80]}); token accepted")

    def push(self, records: Iterable[Dict[str, Any]]) -> PushResult:
        sent = batches = 0
        try:
            for batch in batched((self._event(r) for r in records), self.max_batch_bytes):
                response = self.client.request(
                    "POST", f"{self.base}/services/collector/event", headers=self._headers(), body=b"".join(batch), ok=(200,)
                )
                reply = response.json() or {}
                if reply.get("code", 0) != 0:
                    raise HttpError(f"HEC refused the batch: {reply}", response.status, response.text)
                sent += len(batch)
                batches += 1
        except HttpError as exc:
            return PushResult(self.name, False, sent, batches, _explain(exc))
        return PushResult(self.name, True, sent, batches, f"{sent} events in {batches} batch(es)")


def _explain(exc: HttpError) -> str:
    hints = {
        401: "HEC token missing",
        403: "HEC token invalid or disabled",
        400: "Splunk rejected the payload (check the index exists and the token may write to it)",
        503: "HEC unavailable or overloaded",
    }
    hint = hints.get(exc.status or 0)
    return f"{exc} ({hint})" if hint else str(exc)
