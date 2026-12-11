"""Cloudflare R2 (and any S3-compatible storage): upload each scan's CBOM.

R2 speaks the S3 API at https://<account id>.r2.cloudflarestorage.com with
region "auto". Requests are signed with AWS Signature Version 4, written out
here so no extra package is needed. A custom endpoint (for example a local
SeaweedFS at http://localhost:8333) is accepted for free local testing.

Objects written per scan:
  <prefix>/<host>/<UTC time>/cbom.cdx.json
  <prefix>/<host>/<UTC time>/summary.json
  <prefix>/<host>/latest/cbom.cdx.json      (overwritten each time)
"""

from __future__ import annotations

import datetime as _dt
import hashlib
import hmac
import json
import re
import urllib.parse
from typing import Any, Dict, Optional

from ..cbom import validate
from ..http import HttpClient, HttpError
from . import PushResult

_ACCOUNT = re.compile(r"^[0-9a-f]{32}$")
_BUCKET = re.compile(r"^[a-z0-9][a-z0-9.-]{1,61}[a-z0-9]$")


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _hmac(key: bytes, text: str) -> bytes:
    return hmac.new(key, text.encode("utf-8"), hashlib.sha256).digest()


def sign_v4(method: str, url: str, headers: Dict[str, str], body: bytes, access_key: str,
            secret_key: str, region: str, now: _dt.datetime, service: str = "s3") -> Dict[str, str]:
    """Headers for an AWS Signature Version 4 request (all given headers are signed)."""
    parts = urllib.parse.urlsplit(url)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    day = amz_date[:8]
    payload_hash = _sha256(body)
    signed = {k.lower(): " ".join(str(v).split()) for k, v in headers.items()}
    signed["host"] = parts.netloc
    signed["x-amz-date"] = amz_date
    signed["x-amz-content-sha256"] = payload_hash
    names = sorted(signed)
    query = urllib.parse.parse_qsl(parts.query, keep_blank_values=True)
    canonical_query = "&".join(
        f"{urllib.parse.quote(k, safe='-_.~')}={urllib.parse.quote(v, safe='-_.~')}" for k, v in sorted(query))
    canonical = "\n".join([
        method,
        urllib.parse.quote(parts.path or "/", safe="/-_.~%"),
        canonical_query,
        "".join(f"{n}:{signed[n]}\n" for n in names),
        ";".join(names),
        payload_hash,
    ])
    scope = f"{day}/{region}/{service}/aws4_request"
    to_sign = "\n".join(["AWS4-HMAC-SHA256", amz_date, scope, _sha256(canonical.encode("utf-8"))])
    key = _hmac(_hmac(_hmac(_hmac(("AWS4" + secret_key).encode("utf-8"), day), region), service), "aws4_request")
    signature = hmac.new(key, to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
    out = {k: v for k, v in headers.items()}
    out.update({
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
        "Authorization": f"AWS4-HMAC-SHA256 Credential={access_key}/{scope}, "
                         f"SignedHeaders={';'.join(names)}, Signature={signature}",
    })
    return out


def _s3_error(exc: HttpError) -> str:
    code = re.search(r"<Code>([^<]+)</Code>", exc.body or "")
    code = code.group(1) if code else ""
    if exc.status == 403 or code in ("AccessDenied", "SignatureDoesNotMatch", "InvalidAccessKeyId"):
        return ("access denied: check the access key ID and secret, and that the R2 API token "
                f"has Object Read & Write on this bucket ({code or 'HTTP 403'})")
    if exc.status == 404 or code == "NoSuchBucket":
        return "bucket not found: check the bucket name (and the account ID)"
    if exc.status == 401:
        return f"unauthorized ({code or 'HTTP 401'})"
    return str(exc)


# Regional S3-compatible endpoints sign with their own region: Amazon S3
# (s3.eu-west-1.amazonaws.com), Backblaze B2 (s3.us-west-004.backblazeb2.com),
# Wasabi (s3.eu-central-1.wasabisys.com).
_REGIONAL = re.compile(r"(?:^|\.)s3[.-]([a-z0-9-]+)\.(?:amazonaws\.com|backblazeb2\.com|wasabisys\.com)$")


def endpoint_region(host: str) -> str:
    host = (host or "").lower()
    if host.endswith(".r2.cloudflarestorage.com"):
        return "auto"
    match = _REGIONAL.search(host)
    return match.group(1) if match else "us-east-1"


class R2Sink:
    name = "r2"

    def __init__(self, bucket: str, access_key_id: str, secret_access_key: str,
                 account_id: str = "", endpoint: str = "", prefix: str = "veloce",
                 client: Optional[HttpClient] = None, now=None):
        account_id = (account_id or "").strip().lower()
        endpoint = (endpoint or "").strip().rstrip("/")
        if not endpoint and not account_id:
            raise ValueError("Enter the Cloudflare account ID (or an S3 endpoint URL)")
        if account_id and not endpoint and not _ACCOUNT.match(account_id):
            raise ValueError("The Cloudflare account ID is the 32-character hex ID from the R2 page")
        if endpoint and not endpoint.lower().startswith(("https://", "http://")):
            raise ValueError("The endpoint must start with https:// (or http:// for a local test)")
        if not _BUCKET.match(bucket or ""):
            raise ValueError("Enter the bucket name (lower-case letters, digits, - and .)")
        if not access_key_id or not secret_access_key:
            raise ValueError("Enter the access key ID and the secret access key")
        self.endpoint = endpoint or f"https://{account_id}.r2.cloudflarestorage.com"
        host = urllib.parse.urlsplit(self.endpoint).hostname or ""
        self.region = endpoint_region(host)
        self.bucket = bucket
        self.access_key_id = access_key_id
        self.secret = secret_access_key
        self.prefix = "/".join(p for p in (prefix or "").strip().split("/") if p and p not in (".", ".."))
        self.client = client or HttpClient()
        self._now = now or (lambda: _dt.datetime.now(_dt.timezone.utc))

    def _url(self, key: str) -> str:
        return f"{self.endpoint}/{self.bucket}/{urllib.parse.quote(key, safe='/-_.~')}"

    def _key(self, *parts: str) -> str:
        return "/".join(p for p in (self.prefix,) + parts if p)

    def _request(self, method: str, key: str, body: bytes = b"", content_type: str = ""):
        headers = {"Content-Type": content_type} if content_type else {}
        url = self._url(key)
        signed = sign_v4(method, url, headers, body, self.access_key_id, self.secret, self.region, self._now())
        return self.client.request(method, url, headers=signed, body=body if method == "PUT" else None)

    def test(self) -> PushResult:
        key = self._key(".veloce-connection-test")
        try:
            self._request("PUT", key, b"ok\n", "text/plain")
        except HttpError as exc:
            return PushResult(self.name, False, detail=_s3_error(exc))
        try:
            self._request("DELETE", key)
        except HttpError:
            pass
        return PushResult(self.name, True, detail=f"wrote and removed a test object in {self.bucket}")

    def push(self, cbom: Dict[str, Any], host: str, generated_unix: int,
             summary: Optional[Dict[str, Any]] = None) -> PushResult:
        state, detail = validate(cbom)
        if state == "invalid":
            return PushResult(self.name, False, detail=f"CBOM failed CycloneDX 1.6 validation, not uploaded: {detail}")
        stamp = _dt.datetime.fromtimestamp(generated_unix or 0, tz=_dt.timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        safe_host = re.sub(r"[^A-Za-z0-9_-]+", "-", host).strip("-") or "host"
        body = (json.dumps(cbom, indent=2, ensure_ascii=False) + "\n").encode("utf-8")
        objects = [(self._key(safe_host, stamp, "cbom.cdx.json"), body, "application/vnd.cyclonedx+json")]
        if summary is not None:
            objects.append((self._key(safe_host, stamp, "summary.json"),
                            (json.dumps(summary, indent=2) + "\n").encode("utf-8"), "application/json"))
        objects.append((self._key(safe_host, "latest", "cbom.cdx.json"), body, "application/vnd.cyclonedx+json"))
        written = []
        try:
            for key, data, content_type in objects:
                self._request("PUT", key, data, content_type)
                written.append(key)
        except HttpError as exc:
            return PushResult(self.name, False, detail=_s3_error(exc), files=written)
        return PushResult(self.name, True, len(cbom.get("components", [])), len(written),
                          f"schema {state}; {self.bucket}/{written[0]}", written)
