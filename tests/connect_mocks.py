"""Local mock servers: Splunk HEC and Azure (Entra token + Logs Ingestion)."""

import gzip
import json
import threading
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class _Server:
    def __init__(self, handler_cls, state):
        handler = type("H", (handler_cls,), {"state": state})
        self.httpd = ThreadingHTTPServer(("127.0.0.1", 0), handler)
        self.thread = threading.Thread(target=self.httpd.serve_forever, daemon=True)

    @property
    def url(self):
        return f"http://127.0.0.1:{self.httpd.server_address[1]}"

    def __enter__(self):
        self.thread.start()
        return self

    def __exit__(self, *exc):
        self.httpd.shutdown()
        self.httpd.server_close()


class _Base(BaseHTTPRequestHandler):
    state: dict

    def log_message(self, *args):
        pass

    def _reply(self, code, body=b"", ctype="application/json", headers=None):
        self.send_response(code)
        self.send_header("Content-Type", ctype)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def _body(self):
        raw = self.rfile.read(int(self.headers.get("Content-Length", 0)))
        if self.headers.get("Content-Encoding") == "gzip":
            raw = gzip.decompress(raw)
        return raw


class HecHandler(_Base):
    def do_GET(self):
        if self.path == "/services/collector/health":
            if self.state.get("down"):
                return self._reply(503, b'{"text":"HEC is unhealthy","code":17}')
            return self._reply(200, b'{"text":"HEC is healthy","code":17}')
        self._reply(404)

    def do_POST(self):
        if self.path != "/services/collector/event":
            return self._reply(404)
        body = self._body()
        if self.state.get("down"):
            return self._reply(503, b'{"text":"Server is busy","code":9}')
        if self.state.get("busy", 0) > 0:
            self.state["busy"] -= 1
            return self._reply(503, b'{"text":"Server is busy","code":9}', headers={"Retry-After": "0"})
        auth = self.headers.get("Authorization", "")
        if auth != f"Splunk {self.state['token']}":
            return self._reply(403, b'{"text":"Invalid token","code":4}')
        events = [json.loads(line) for line in body.decode("utf-8").splitlines() if line.strip()]
        # Real HEC: metadata must be strings/numbers, never null.
        for number, event in enumerate(events):
            bad = [k for k in ("host", "source", "sourcetype", "index") if k in event and not isinstance(event[k], str)]
            if bad or not isinstance(event.get("time", 0), (int, float)) or "event" not in event:
                return self._reply(400, json.dumps({"text": "Invalid data format", "code": 6,
                                                    "invalid-event-number": number}).encode())
        self.state.setdefault("batches", []).append(len(body))
        self.state.setdefault("events", []).extend(events)
        self._reply(200, b'{"text":"Success","code":0}')


def hec(token="test-token"):
    state = {"token": token}
    return _Server(HecHandler, state), state


class AzureHandler(_Base):
    def do_POST(self):
        path = urllib.parse.urlparse(self.path)
        if path.path.endswith("/oauth2/v2.0/token"):
            form = urllib.parse.parse_qs(self._body().decode())
            self.state.setdefault("token_requests", []).append({k: v[0] for k, v in form.items()})
            if form.get("client_secret", [""])[0] != self.state["secret"]:
                return self._reply(400, b'{"error":"invalid_client","error_description":"AADSTS7000215: Invalid client secret."}')
            return self._reply(200, json.dumps({"access_token": "tok-123", "expires_in": 3599, "token_type": "Bearer"}).encode())
        if "/dataCollectionRules/" in path.path and "/streams/" in path.path:
            if self.headers.get("Authorization") != "Bearer tok-123":
                return self._reply(401, b'{"error":{"code":"InvalidToken"}}')
            if self.state.get("forbidden"):
                return self._reply(403, b'{"error":{"code":"Forbidden"}}')
            raw_len = int(self.headers.get("Content-Length", 0))
            body = self._body()
            if raw_len > 1024 * 1024 or len(body) > 1024 * 1024:
                return self._reply(413, b'{"error":{"code":"ContentLengthLimitExceeded"}}')
            rows = json.loads(body)
            assert isinstance(rows, list)
            self.state.setdefault("calls", []).append({"path": self.path, "rows": len(rows), "bytes": len(body),
                                                       "gzip": self.headers.get("Content-Encoding") == "gzip"})
            self.state.setdefault("rows", []).extend(rows)
            return self._reply(204)
        self._reply(404)


def azure(secret="s3cret"):
    state = {"secret": secret}
    return _Server(AzureHandler, state), state


class S3Handler(_Base):
    """S3 / R2 object storage. Checks every request's Signature Version 4
    from the received headers (its own implementation) and keeps objects."""

    def _verify(self, body):
        import hashlib
        import hmac
        import re
        auth = self.headers.get("Authorization", "")
        m = re.match(r"AWS4-HMAC-SHA256 Credential=([^/]+)/(\d{8})/([^/]+)/s3/aws4_request, "
                     r"SignedHeaders=([^,]+), Signature=([0-9a-f]{64})$", auth)
        if not m or m.group(1) != self.state["access_key"]:
            return "InvalidAccessKeyId"
        _, day, region, names, signature = m.groups()
        if hashlib.sha256(body).hexdigest() != self.headers.get("x-amz-content-sha256"):
            return "XAmzContentSHA256Mismatch"
        path, _, query = self.path.partition("?")
        canonical = "\n".join([self.command, path, query,
                               "".join(f"{n}:{self.headers.get(n, '').strip()}\n" for n in names.split(";")),
                               names, self.headers["x-amz-content-sha256"]])
        scope = f"{day}/{region}/s3/aws4_request"
        to_sign = f"AWS4-HMAC-SHA256\n{self.headers['x-amz-date']}\n{scope}\n" + hashlib.sha256(canonical.encode()).hexdigest()
        key = ("AWS4" + self.state["secret"]).encode()
        for part in (day, region, "s3", "aws4_request"):
            key = hmac.new(key, part.encode(), hashlib.sha256).digest()
        expected = hmac.new(key, to_sign.encode(), hashlib.sha256).hexdigest()
        self.state["regions"].add(region)
        return None if hmac.compare_digest(expected, signature) else "SignatureDoesNotMatch"

    def _handle(self):
        body = self._body() if self.command == "PUT" else b""
        error = self._verify(body)
        if error:
            return self._reply(403, f"<Error><Code>{error}</Code></Error>".encode(), "application/xml")
        bucket, _, key = urllib.parse.unquote(self.path.lstrip("/").split("?")[0]).partition("/")
        if bucket not in self.state["buckets"]:
            return self._reply(404, b"<Error><Code>NoSuchBucket</Code></Error>", "application/xml")
        if self.command == "PUT":
            self.state["objects"][f"{bucket}/{key}"] = (body, self.headers.get("Content-Type"))
            return self._reply(200)
        if self.command == "DELETE":
            self.state["objects"].pop(f"{bucket}/{key}", None)
            self.state["deleted"].append(key)
            return self._reply(204)
        return self._reply(405)

    do_PUT = do_DELETE = _handle


def s3(access_key="AK", secret="SECRET", buckets=("veloce-cboms",)):
    state = {"access_key": access_key, "secret": secret, "buckets": set(buckets), "objects": {},
             "deleted": [], "regions": set()}
    return _Server(S3Handler, state), state


class PqcHandler(_Base):
    """The PQC platform's /api/veloce/qsearch: Bearer key, gzip JSON body."""

    def do_POST(self):
        state = self.state
        key = (self.headers.get("Authorization") or "").replace("Bearer ", "")
        if key not in state["keys"]:
            return self._reply(401, json.dumps({"ok": False, "error": "This API key is not valid."}).encode())
        if "check=1" in self.path:
            return self._reply(200, json.dumps({"ok": True, "check": True}).encode())
        state["encoding"] = self.headers.get("Content-Encoding")
        body = json.loads(self._body())
        state["uploads"].append((key, body))
        return self._reply(201, json.dumps({"ok": True, "id": "abc", "url": "https://pqc.example/dashboard/abc"}).encode())


def pqc(keys=("lr_live_" + "a" * 48,)):
    state = {"keys": set(keys), "uploads": [], "encoding": None}
    return _Server(PqcHandler, state), state
