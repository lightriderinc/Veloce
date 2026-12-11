"""Small HTTPS client with retries, used by every connector.

* TLS verification is on unless a connector is configured with
  verify_tls = false (local test instances with self-signed certificates).
* 429 and 5xx responses and network errors are retried with exponential
  backoff and jitter; Retry-After is honoured.
* Other 4xx responses fail at once: retrying a bad token or a bad payload
  only hides the problem.
"""

from __future__ import annotations

import gzip
import json
import random
import ssl
import time
import urllib.error
import urllib.request
from dataclasses import dataclass
from typing import Any, Callable, Dict, Optional

from . import __version__

USER_AGENT = f"veloce-connect/{__version__}"
RETRY_STATUS = {408, 429, 500, 502, 503, 504}


class HttpError(Exception):
    def __init__(self, message: str, status: Optional[int] = None, body: str = ""):
        super().__init__(message)
        self.status = status
        self.body = body


@dataclass
class Response:
    status: int
    body: bytes
    headers: Dict[str, str]

    def json(self) -> Any:
        return json.loads(self.body.decode("utf-8")) if self.body else None

    @property
    def text(self) -> str:
        return self.body.decode("utf-8", "replace")


def tls_context(verify: bool = True, ca_file: Optional[str] = None) -> ssl.SSLContext:
    if not verify:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        return context
    context = ssl.create_default_context(cafile=ca_file) if ca_file else ssl.create_default_context()
    context.minimum_version = ssl.TLSVersion.TLSv1_2
    return context


class HttpClient:
    def __init__(
        self,
        verify_tls: bool = True,
        ca_file: Optional[str] = None,
        timeout_s: float = 30.0,
        max_attempts: int = 5,
        backoff_base_s: float = 1.0,
        backoff_max_s: float = 30.0,
        sleep: Callable[[float], None] = time.sleep,
    ):
        self.context = tls_context(verify_tls, ca_file)
        self.timeout_s = timeout_s
        self.max_attempts = max(1, max_attempts)
        self.backoff_base_s = backoff_base_s
        self.backoff_max_s = backoff_max_s
        self._sleep = sleep

    def request(
        self,
        method: str,
        url: str,
        headers: Optional[Dict[str, str]] = None,
        body: Optional[bytes] = None,
        gzip_body: bool = False,
        ok: tuple = (200, 201, 202, 204),
    ) -> Response:
        if not url.lower().startswith(("https://", "http://")):
            raise HttpError(f"unsupported URL scheme: {url}")
        all_headers = {"User-Agent": USER_AGENT}
        all_headers.update(headers or {})
        data = body
        if body is not None and gzip_body:
            data = gzip.compress(body)
            all_headers["Content-Encoding"] = "gzip"
        last_error: Optional[HttpError] = None
        for attempt in range(1, self.max_attempts + 1):
            request = urllib.request.Request(url, data=data, method=method, headers=all_headers)
            retry_after: Optional[float] = None
            try:
                kwargs = {"timeout": self.timeout_s}
                if url.lower().startswith("https://"):
                    kwargs["context"] = self.context
                with urllib.request.urlopen(request, **kwargs) as raw:
                    response = Response(raw.status, raw.read(), dict(raw.headers.items()))
                if response.status in ok:
                    return response
                last_error = HttpError(f"{method} {url} -> HTTP {response.status}", response.status, response.text[:2000])
                if response.status not in RETRY_STATUS:
                    raise last_error
            except urllib.error.HTTPError as exc:
                text = exc.read().decode("utf-8", "replace")[:2000] if exc.fp else ""
                last_error = HttpError(f"{method} {_safe(url)} -> HTTP {exc.code}: {text[:300]}", exc.code, text)
                if exc.code not in RETRY_STATUS:
                    raise last_error
                retry_after = _retry_after(exc.headers.get("Retry-After") if exc.headers else None)
            except (urllib.error.URLError, OSError, ssl.SSLError) as exc:
                reason = getattr(exc, "reason", exc)
                if isinstance(reason, ssl.SSLCertVerificationError) or isinstance(exc, ssl.SSLCertVerificationError):
                    raise HttpError(
                        f"TLS certificate check failed for {_safe(url)}: {reason}. Set ca_file to the "
                        "server's CA, or verify_tls = false for a local test instance."
                    )
                last_error = HttpError(f"{method} {_safe(url)} failed: {reason}")
            if attempt < self.max_attempts:
                delay = retry_after if retry_after is not None else min(
                    self.backoff_max_s, self.backoff_base_s * (2 ** (attempt - 1))
                ) * (0.5 + random.random() / 2)
                self._sleep(delay)
        assert last_error is not None
        raise last_error


def _retry_after(value: Optional[str]) -> Optional[float]:
    if not value:
        return None
    try:
        return min(120.0, max(0.0, float(value)))
    except ValueError:
        return None


def _safe(url: str) -> str:
    """URL without query string (may carry codes or signatures)."""
    return url.split("?", 1)[0]
