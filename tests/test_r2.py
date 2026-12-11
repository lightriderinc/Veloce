"""Cloudflare R2 (Cloudflare B): CBOM upload over the S3 API, signed with AWS
Signature Version 4 without extra packages."""
import datetime as dt
import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).parent))

import connect_mocks as mocks  # noqa: E402
from connect_helpers import finding, write_report  # noqa: E402
from desktop.veloce_connect.cbom import build_cbom  # noqa: E402
from desktop.veloce_connect.http import HttpClient  # noqa: E402
from desktop.veloce_connect.model import load_run  # noqa: E402
from desktop.veloce_connect.sinks.r2 import R2Sink, sign_v4  # noqa: E402

ACCOUNT = "0123456789abcdef0123456789abcdef"


def test_signature_matches_the_aws_example():
    """AWS documentation, Signature Version 4, "GET Object" example."""
    headers = sign_v4("GET", "https://examplebucket.s3.amazonaws.com/test.txt", {"Range": "bytes=0-9"}, b"",
                      "AKIAIOSFODNN7EXAMPLE", "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY", "us-east-1",
                      dt.datetime(2013, 5, 24, tzinfo=dt.timezone.utc))
    assert headers["Authorization"] == (
        "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, "
        "SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, "
        "Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41")


def test_r2_endpoint_and_settings_checks():
    sink = R2Sink("veloce-cboms", "AK", "S", account_id=ACCOUNT.upper())
    assert sink.endpoint == f"https://{ACCOUNT}.r2.cloudflarestorage.com" and sink.region == "auto"
    assert R2Sink("b-1", "AK", "S", endpoint="http://localhost:9000/").region == "us-east-1"
    # Regional S3-compatible services sign with the region in their host name.
    for url, region in (("https://s3.us-west-004.backblazeb2.com", "us-west-004"),
                        ("https://s3.eu-west-1.amazonaws.com", "eu-west-1"),
                        ("https://s3.eu-central-1.wasabisys.com", "eu-central-1"),
                        ("https://s3.amazonaws.com", "us-east-1")):
        assert R2Sink("b-1", "AK", "S", endpoint=url).region == region, url
    assert R2Sink("b-1", "AK", "S", account_id=ACCOUNT, prefix="/a/../b/").prefix == "a/b"
    for kwargs, message in [({}, "account ID"), ({"account_id": "xyz"}, "32-character"),
                            ({"endpoint": "ftp://x"}, "https://")]:
        with pytest.raises(ValueError, match=message):
            R2Sink("veloce-cboms", "AK", "S", **kwargs)
    with pytest.raises(ValueError, match="bucket"):
        R2Sink("Bad_Bucket", "AK", "S", account_id=ACCOUNT)
    with pytest.raises(ValueError, match="secret"):
        R2Sink("veloce-cboms", "AK", "", account_id=ACCOUNT)


def test_upload_the_cbom(tmp_path):
    run = load_run(write_report(tmp_path / "r", [finding("C:\\p\\a.c", "RSA", line=3)]), host="LAPTOP 1")
    cbom = build_cbom(run)
    server, state = mocks.s3()
    with server:
        sink = R2Sink("veloce-cboms", "AK", "SECRET", endpoint=server.url, prefix="veloce",
                      client=HttpClient(max_attempts=1))
        assert sink.test().ok and state["deleted"] == ["veloce/.veloce-connection-test"]
        result = sink.push(cbom, run.host, 1796643556, summary={"findings_total": 1})
    assert result.ok and result.batches == 3, result.detail
    keys = sorted(state["objects"])
    assert keys == ["veloce-cboms/veloce/LAPTOP-1/20261207T113916Z/cbom.cdx.json",
                    "veloce-cboms/veloce/LAPTOP-1/20261207T113916Z/summary.json",
                    "veloce-cboms/veloce/LAPTOP-1/latest/cbom.cdx.json"]
    body, content_type = state["objects"][keys[0]]
    assert json.loads(body)["serialNumber"] == cbom["serialNumber"]
    assert content_type == "application/vnd.cyclonedx+json"


def test_clear_errors_for_wrong_key_secret_and_bucket():
    server, state = mocks.s3()
    with server:
        client = HttpClient(max_attempts=1)
        wrong_secret = R2Sink("veloce-cboms", "AK", "WRONG", endpoint=server.url, client=client).test()
        wrong_key = R2Sink("veloce-cboms", "NOPE", "SECRET", endpoint=server.url, client=client).test()
        no_bucket = R2Sink("other-bucket", "AK", "SECRET", endpoint=server.url, client=client).test()
    assert not wrong_secret.ok and "access denied" in wrong_secret.detail and "SignatureDoesNotMatch" in wrong_secret.detail
    assert not wrong_key.ok and "InvalidAccessKeyId" in wrong_key.detail
    assert not no_bucket.ok and "bucket not found" in no_bucket.detail


def test_an_invalid_cbom_is_not_uploaded():
    server, state = mocks.s3()
    with server:
        sink = R2Sink("veloce-cboms", "AK", "SECRET", endpoint=server.url, client=HttpClient(max_attempts=1))
        result = sink.push({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": "x"}, "h", 0)
    assert not result.ok and state["objects"] == {}
