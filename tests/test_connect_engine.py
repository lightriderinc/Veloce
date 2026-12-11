"""Veloce Connect engine (desktop/veloce_connect): report filtering, scan
history and diff, CycloneDX 1.6 CBOM, Splunk HEC, Microsoft Sentinel,
SonarQube and CBOM file delivery. Runs against local mock servers."""
import gzip
import json
import ssl
import subprocess
import sys
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

ROOT = Path(__file__).parents[1]
sys.path.insert(0, str(ROOT))
sys.path.insert(0, str(Path(__file__).parent))

import connect_mocks as mocks  # noqa: E402
from connect_helpers import finding, write_report  # noqa: E402
from desktop.veloce_connect.cbom import build_cbom, validate  # noqa: E402
from desktop.veloce_connect.history import History, RunLock  # noqa: E402
from desktop.veloce_connect.http import HttpClient, HttpError  # noqa: E402
from desktop.veloce_connect.model import finding_id, load_run  # noqa: E402
from desktop.veloce_connect.records import build_records  # noqa: E402
from desktop.veloce_connect.sinks.cbom_file import CbomFileSink  # noqa: E402
from desktop.veloce_connect.sinks.sentinel import COLUMNS, SentinelSink, to_row  # noqa: E402
from desktop.veloce_connect.sinks.sonarqube import SonarQubeSink, build_report, relative_path  # noqa: E402
from desktop.veloce_connect.sinks.splunk import SplunkHecSink  # noqa: E402

FAST = dict(backoff_base_s=0, backoff_max_s=0, sleep=lambda s: None)

def test_report_dirs_are_excluded_and_counts_recomputed(tmp_path):
    old = "C:\\Users\\v\\Documents\\Veloce Reports\\qsearch-1"
    findings = [
        finding("C:\\src\\a.c", "RSA", line=3),
        finding("C:\\src\\b.py", "ML-KEM", cls="pqc-ready", priority="none"),
        finding(old + "\\findings.json", "RSA", line=10),
        finding(old + "\\cbom.cdx.json", "ML-KEM", cls="pqc-ready", line=4),
        finding(old + "\\executive-summary.txt", "RSA", line=9),
        # one report-named file alone is not a report directory
        finding("C:\\proj\\findings.json", "Ed25519", line=2),
    ]
    run = load_run(write_report(tmp_path / "r", findings), host="H1")
    assert run.excluded_report_findings == 3
    assert {f.asset for f in run.findings} == {"C:\\src\\a.c", "C:\\src\\b.py", "C:\\proj\\findings.json"}
    assert run.counts["quantum-vulnerable"] == 2 and run.counts["pqc-ready"] == 1
    assert run.readiness_percent == 33
    assert run.scan_id == "h1-1800000000"


def test_explicit_exclude_dirs_and_line_parsing(tmp_path):
    findings = [finding("C:\\Users\\v\\AppData\\Local\\Lightrider\\Veloce\\connect\\x.c", "RSA", line=1),
                finding("/srv/app/k.pem", "RSA", line=None)]
    run = load_run(write_report(tmp_path / "r", findings),
                   exclude_dirs=["C:\\Users\\v\\AppData\\Local\\Lightrider\\Veloce\\connect"], host="h")
    assert len(run.findings) == 1
    f = run.findings[0]
    assert (f.location, f.line) == ("/srv/app/k.pem", None)


def test_finding_ids_are_stable_and_duplicates_dropped(tmp_path):
    raw = finding("C:\\a.c", "RSA", line=7)
    assert finding_id(raw) == finding_id(dict(raw))
    run = load_run(write_report(tmp_path / "r", [raw, dict(raw)]), host="h")
    assert len(run.findings) == 1


def test_not_a_report(tmp_path):
    with pytest.raises(FileNotFoundError):
        load_run(tmp_path)


def test_history_diff_new_and_resolved(tmp_path):
    state = tmp_path / "state"
    h = History(state, retention=5)
    r1 = load_run(write_report(tmp_path / "r1", [finding("C:\\a.c", "RSA", line=1),
                                                  finding("C:\\b.c", "DH", line=2)], generated=100), host="h")
    d1 = h.record(r1)
    assert d1["baseline"] is True
    r2 = load_run(write_report(tmp_path / "r2", [finding("C:\\a.c", "RSA", line=1),
                                                  finding("C:\\c.c", "3DES", line=5, priority="P3"),
                                                  finding("C:\\d.c", "ML-KEM", cls="pqc-ready", priority="none")],
                               generated=200), host="h")
    d2 = h.record(r2)
    assert d2["baseline"] is False and d2["previous_scan_id"] == "h-100"
    assert d2["new_findings"] == 2 and d2["resolved_findings"] == 1
    assert d2["new_algorithms"] == ["3DES", "ML-KEM"] and d2["removed_algorithms"] == ["DH"]
    assert d2["readiness_delta"] == 33
    assert d2["new"][0]["algorithm"] == "3DES"  # quantum-vulnerable first
    assert d2["resolved"][0]["algorithm"] == "DH"
    # same report again: the stored diff comes back, no fake "no changes" diff
    assert h.record(r2)["new_findings"] == 2
    assert [s["scan_id"] for s in h.trend()] == ["h-100", "h-200"]
    with gzip.open(state / "runs" / "h-200" / "index.json.gz", "rt") as fh:
        assert len(json.load(fh)) == 3


def test_history_retention(tmp_path):
    h = History(tmp_path / "s", retention=2)
    for t in (1, 2, 3, 4):
        h.record(load_run(write_report(tmp_path / f"r{t}", [finding("C:\\a.c", "RSA", line=t)], generated=t), host="h"))
    assert h.run_ids() == ["h-3", "h-4"] and h.latest_id() == "h-4"


def test_run_lock(tmp_path):
    with RunLock(tmp_path / "run.lock"):
        with pytest.raises(RuntimeError, match="in progress"):
            with RunLock(tmp_path / "run.lock"):
                pass
    with RunLock(tmp_path / "run.lock"):
        pass



def _run(tmp_path, n=3):
    fs = [finding("C:\\proj\\src\\a.c", "RSA", line=4),
          finding("C:\\proj\\src\\b.py", "ML-KEM", cls="pqc-ready", priority="none", line=2),
          finding("C:\\proj\\src\\c.py", "pyca/cryptography", cls="context", priority="none", line=1),
          finding("C:\\proj\\certs\\k.pem", "Ed25519", line=None, priority="P2"),
          finding("C:\\elsewhere\\x.c", "3DES", line=9, priority="P3"),
          finding("C:\\Windows\\System32\\bcrypt.dll", "library: Windows CNG BCrypt provider (bcrypt.dll)", cls="context",
                  priority="none", line=None),
          finding("host", "Windows system FIPS policy: disabled", cls="context", priority="none", line=None)]
    return load_run(write_report(tmp_path / "rep", fs), host="WS-01")


# ---------------- CBOM ----------------

def test_cbom_is_valid_cyclonedx_16(tmp_path):
    cbom = build_cbom(_run(tmp_path))
    assert validate(cbom) == ("valid", "CycloneDX 1.6 strict schema")
    assert cbom["serialNumber"].startswith("urn:uuid:")
    assert cbom["serialNumber"] == build_cbom(_run(tmp_path))["serialNumber"]  # stable per scan
    by_name = {c["name"]: c for c in cbom["components"]}
    assert by_name["Windows CNG BCrypt provider (bcrypt.dll)"]["type"] == "library"
    rsa = by_name["RSA"]["cryptoProperties"]
    assert rsa["algorithmProperties"]["nistQuantumSecurityLevel"] == 0 and rsa["oid"] == "1.2.840.113549.1.1.1"
    assert by_name["RSA"]["evidence"]["occurrences"][0] == {"location": "C:\\proj\\src\\a.c", "line": 4,
                                                            "additionalContext": "test"}
    assert "Windows system FIPS policy: disabled" not in by_name
    assert {"name": "veloce:host:windows_system_fips_policy", "value": "disabled"} in cbom["metadata"]["properties"]
    assert len({c["bom-ref"] for c in cbom["components"]}) == len(cbom["components"])



def test_cbom_file_sink(tmp_path):
    run = _run(tmp_path)
    result = CbomFileSink(str(tmp_path / "out")).push(build_cbom(run), run.host, run.generated_unix)
    assert result.ok and Path(result.files[0]).name == "veloce-cbom-WS-01-20270115T080000Z.cdx.json"
    bad = CbomFileSink(str(tmp_path / "out2")).push({"bomFormat": "CycloneDX", "specVersion": "1.6", "version": 1,
                                                     "components": [{"type": "nonsense"}]}, "h", 0)
    assert not bad.ok and "validation" in bad.detail


# ---------------- records ----------------

def test_records_modes(tmp_path):
    run = _run(tmp_path)
    kinds = lambda mode: [r["record_type"] for r in build_records(run, None, mode)]
    assert kinds("none").count("finding") == 0
    assert kinds("actionable").count("finding") == 4      # qv + pqc-ready only
    assert kinds("changes").count("finding") == 4         # no history yet: full actionable list
    later = [r["record_type"] for r in build_records(run, {"baseline": False, "new": [{"finding_id": "x"}], "resolved": []}, "changes")]
    assert later.count("finding") == 0 and later.count("change") == 1
    assert kinds("all").count("finding") == 7
    with pytest.raises(ValueError):
        list(build_records(run, None, "bogus"))


# ---------------- Splunk ----------------

def test_splunk_push_batches_and_sourcetypes(tmp_path):
    server, state = mocks.hec()
    with server:
        sink = SplunkHecSink(server.url + "/services/collector/event", "test-token", index="veloce",
                             max_batch_bytes=1500, client=HttpClient(**FAST))
        result = sink.push(build_records(_run(tmp_path), None, "all"))
    assert result.ok and result.records == len(state["events"]) == 1 + 7 + 7
    assert result.batches > 1 and max(state["batches"]) <= 1500
    types = {e["sourcetype"] for e in state["events"]}
    assert types == {"veloce:qsearch:scan", "veloce:qsearch:asset", "veloce:qsearch:finding"}
    assert all(e["index"] == "veloce" and e["host"] == "WS-01" for e in state["events"])
    assert state["events"][0]["event"]["readiness_percent"] == 25


def test_splunk_retries_busy_then_succeeds(tmp_path):
    server, state = mocks.hec()
    state["busy"] = 2
    with server:
        result = SplunkHecSink(server.url, "test-token", client=HttpClient(**FAST)).push(build_records(_run(tmp_path), None, "none"))
    assert result.ok and state["busy"] == 0


def test_splunk_bad_token_fails_fast_with_hint(tmp_path):
    server, state = mocks.hec()
    calls = []
    with server:
        client = HttpClient(**{**FAST, "sleep": calls.append})
        result = SplunkHecSink(server.url, "wrong", client=client).push(build_records(_run(tmp_path), None, "none"))
        test = SplunkHecSink(server.url, "wrong", client=client).test()
    assert not result.ok and "token invalid" in result.detail and calls == []
    assert not test.ok


def test_splunk_requires_token():
    with pytest.raises(ValueError, match="token"):
        SplunkHecSink("https://x:8088", "")


def test_tls_verification(tmp_path):
    """Self-signed HTTPS: refused by default, accepted with verify_tls=False or the CA file."""
    cert, key = tmp_path / "c.pem", tmp_path / "k.pem"
    subprocess.run(["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-keyout", str(key), "-out", str(cert),
                    "-days", "1", "-subj", "/CN=127.0.0.1", "-addext", "subjectAltName=IP:127.0.0.1"],
                   check=True, capture_output=True)
    state = {"token": "t"}
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), type("H", (mocks.HecHandler,), {"state": state}))
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    ctx.load_cert_chain(cert, key)
    httpd.socket = ctx.wrap_socket(httpd.socket, server_side=True)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    url = f"https://127.0.0.1:{httpd.server_address[1]}"
    try:
        strict = SplunkHecSink(url, "t", client=HttpClient(**FAST)).test()
        assert not strict.ok and "certificate" in strict.detail
        assert SplunkHecSink(url, "t", client=HttpClient(verify_tls=False, **FAST)).test().ok
        assert SplunkHecSink(url, "t", client=HttpClient(ca_file=str(cert), **FAST)).test().ok
    finally:
        httpd.shutdown()


# ---------------- Sentinel ----------------

def test_sentinel_push_token_gzip_and_rows(tmp_path):
    server, state = mocks.azure()
    with server:
        sink = SentinelSink("tenant-1", "client-1", "s3cret", server.url, "dcr-abc", authority_override=server.url,
                            client=HttpClient(**FAST))
        assert sink.test().ok
        result = sink.push(build_records(_run(tmp_path), None, "all"))
    assert result.ok and result.records == 15
    assert len(state["token_requests"]) == 1          # token cached between calls
    tr = state["token_requests"][0]
    assert tr["scope"] == "https://monitor.azure.com//.default" and tr["grant_type"] == "client_credentials"
    call = state["calls"][-1]
    assert call["gzip"] and "/dataCollectionRules/dcr-abc/streams/Custom-VeloceQSearch?api-version=2023-01-01" in call["path"]
    for row in state["rows"]:
        assert set(row) <= set(COLUMNS), set(row) - set(COLUMNS)
        assert row["TimeGenerated"].endswith("Z")
    scan = next(r for r in state["rows"] if r["RecordType"] == "scan")
    assert scan["ReadinessPercent"] == 25 and scan["Host"] == "WS-01" and scan["Details"]["findings_total"] == 7


def test_sentinel_splits_under_1mb(tmp_path):
    fs = [finding(f"C:\\big\\f{i}.c", "RSA", line=i) for i in range(6000)]
    run = load_run(write_report(tmp_path / "big", fs), host="h")
    server, state = mocks.azure()
    with server:
        result = SentinelSink("t", "c", "s3cret", server.url, "dcr", authority_override=server.url,
                              client=HttpClient(**FAST)).push(build_records(run, None, "all"))
    assert result.ok and result.batches >= 2 and all(c["bytes"] < 1024 * 1024 for c in state["calls"])


def test_sentinel_errors_explained(tmp_path):
    server, state = mocks.azure()
    with server:
        bad_secret = SentinelSink("t", "c", "nope", server.url, "dcr", authority_override=server.url,
                                  client=HttpClient(**FAST)).test()
        state["forbidden"] = True
        no_role = SentinelSink("t", "c", "s3cret", server.url, "dcr", authority_override=server.url,
                               client=HttpClient(**FAST)).test()
    assert "AADSTS" in bad_secret.detail and "Entra ID rejected" in bad_secret.detail
    assert "Monitoring Metrics Publisher" in no_role.detail


def test_sentinel_usgov_scope():
    sink = SentinelSink("t", "c", "s", "https://x.ingest.monitor.azure.us", "dcr", cloud="usgov")
    assert sink.authority == "https://login.microsoftonline.us" and sink.scope == "https://monitor.azure.us//.default"


def test_arm_template_matches_connector_columns():
    template = json.loads((ROOT / "integrations" / "sentinel" / "veloce-sentinel.json").read_text())
    table = next(r for r in template["resources"] if r["type"].endswith("/tables"))
    dcr = next(r for r in template["resources"] if r["type"] == "Microsoft.Insights/dataCollectionRules")
    expected = [{"name": k, "type": v} for k, v in COLUMNS.items()]
    assert table["properties"]["schema"]["columns"] == expected
    assert dcr["properties"]["streamDeclarations"]["Custom-VeloceQSearch"]["columns"] == expected
    assert dcr["kind"] == "Direct"
    assert to_row({"record_type": "finding", "time": 0, "line": 3})["Line"] == 3


# ---------------- SonarQube ----------------

def test_sonar_report(tmp_path):
    run = _run(tmp_path)
    report = build_report(run, "C:\\proj")
    paths = {i["primaryLocation"]["filePath"] for i in report["issues"]}
    assert paths == {"src/a.c", "certs/k.pem"}                       # only inside the project, qv only
    rsa = next(i for i in report["issues"] if i["primaryLocation"]["filePath"] == "src/a.c")
    assert rsa["primaryLocation"]["textRange"] == {"startLine": 4} and "ML-KEM-768" in rsa["primaryLocation"]["message"]
    pem = next(i for i in report["issues"] if i["primaryLocation"]["filePath"] == "certs/k.pem")
    assert "textRange" not in pem["primaryLocation"]
    rule = next(r for r in report["rules"] if r["id"] == rsa["ruleId"])
    assert rule["impacts"] == [{"softwareQuality": "SECURITY", "severity": "HIGH"}] and rule["engineId"] == "veloce-qsearch"
    with_ready = build_report(run, "c:\\PROJ", include_pqc_ready=True)  # case-insensitive on Windows paths
    assert len(with_ready["issues"]) == 3
    out = SonarQubeSink(str(tmp_path / "proj")).push(run)
    assert out.ok and Path(out.files[0]).name == "veloce-sonar-issues.json"


def test_relative_path_posix_is_case_sensitive():
    assert relative_path("/srv/App/a.c", "/srv/app") is None
    assert relative_path("/srv/app/x/a.c", "/srv/app/") == "x/a.c"


def test_http_rejects_other_schemes():
    with pytest.raises(HttpError):
        HttpClient().request("GET", "file:///etc/passwd")


def test_splunk_connection_test_event_is_valid_for_hec():
    """The Test button's event has no scan host; HEC rejects a null host with
    HTTP 400 "Invalid data format" (code 6), so a host is always filled in."""
    server, state = mocks.hec("tok")
    with server:
        result = SplunkHecSink(server.url, "tok", client=HttpClient(**FAST)).test()
    assert result.ok, result.detail
    event = state["events"][0]
    assert isinstance(event["host"], str) and event["host"]
    assert event["sourcetype"] == "veloce:qsearch:connection_test"
    assert None not in event["event"].values()
    assert "host" not in event["event"]          # metadata only: Splunk would show it twice


def test_cbom_follows_ibm_sonar_cryptography_layout(tmp_path):
    """Standard algorithm names, EC keys as pke with the EC public-key OID,
    private keys and certificates linked to their algorithm, as in the CBOM
    IBM's Sonar Cryptography writes (the format AQtive Guard validated)."""
    cert_sha = "sha256:" + "ab" * 32
    fs = [
        finding("C:\\p\\a.py", "ECDSA/ECDH P-256", line=6),
        finding("C:\\p\\b.ts", "ML-KEM", cls="pqc-ready", priority="none", line=3),
        finding("C:\\p\\c.ts", "ML-KEM (Kyber)", cls="pqc-ready", priority="none", line=9),
        dict(finding("C:\\p\\k.pem", "RSA", line=1), cryptographic_service="key material at rest",
             detail='pattern "BEGIN RSA PRIVATE KEY": -----BEGIN RSA PRIVATE KEY-----'),
        dict(finding("C:\\p\\ca.pem", "RSA", line=None), cryptographic_service="authentication (X.509 certificate)",
             source_of_evidence=cert_sha),
        dict(finding("C:\\q\\ca-copy.crt", "RSA", line=None), cryptographic_service="authentication (X.509 certificate)",
             source_of_evidence=cert_sha),
    ]
    cbom = build_cbom(load_run(write_report(tmp_path / "r", fs), host="h"))
    assert validate(cbom)[0] == "valid"
    by_name = {c["name"]: c for c in cbom["components"]}
    ec = by_name["EC-secp256r1"]["cryptoProperties"]
    assert ec["algorithmProperties"]["primitive"] == "pke" and ec["oid"] == "1.2.840.10045.2.1"
    assert {"name": "veloce:qsearch_name", "value": "ECDSA/ECDH P-256"} in by_name["EC-secp256r1"]["properties"]
    mlkem = by_name["ML-KEM"]                               # ML-KEM and ML-KEM (Kyber) are one entry
    assert "ML-KEM (Kyber)" not in by_name
    assert {"name": "veloce:occurrences", "value": "2"} in mlkem["properties"]
    key = next(c for c in cbom["components"] if c["name"].startswith("private-key@"))
    material = key["cryptoProperties"]["relatedCryptoMaterialProperties"]
    assert material == {"type": "private-key", "algorithmRef": by_name["RSA"]["bom-ref"]}
    certs = [c for c in cbom["components"] if c["name"].startswith("certificate@")]
    assert len(certs) == 1                                  # one certificate, found in two files
    assert [o["location"] for o in certs[0]["evidence"]["occurrences"]] == ["C:\\p\\ca.pem", "C:\\q\\ca-copy.crt"]
    assert certs[0]["cryptoProperties"]["certificateProperties"]["certificateExtension"] == "pem"
    deps = {d["ref"]: d["dependsOn"] for d in cbom["dependencies"]}
    assert deps[key["bom-ref"]] == [by_name["RSA"]["bom-ref"]]
    assert deps[certs[0]["bom-ref"]] == [by_name["RSA"]["bom-ref"]]


def test_registered_os_algorithms_join_standard_cbom_components(tmp_path):
    """Phase 2 host findings (Windows CNG, key storage providers, Schannel
    groups, Linux kernel) map to standard CBOM names; summaries become host
    properties, not algorithms."""
    def host(asset, algorithm, cls, service, risk="info", evidence="BCryptEnumAlgorithms"):
        return dict(finding(asset, algorithm, cls=cls, line=None, service=service, risk=risk,
                            priority="P2" if cls == "quantum-vulnerable" else "none"),
                    source_of_evidence=evidence, provenance="directly observed", collector="host")
    cng = "Windows CNG (bcrypt.dll)"
    fs = [
        finding("C:\\p\\a.c", "RSA", line=4),
        host(cng, "Windows CNG algorithm: RSA", "quantum-vulnerable", "OS crypto API (Windows CNG)", "high", "BCryptEnumAlgorithms name=RSA"),
        host(cng, "Windows CNG algorithm: ECDH_P256", "quantum-vulnerable", "OS crypto API (Windows CNG)", "high", "BCryptEnumAlgorithms name=ECDH_P256"),
        host(cng, "Windows CNG algorithm: ML-KEM", "pqc-ready", "OS crypto API (Windows CNG)", "info", "BCryptEnumAlgorithms name=ML-KEM"),
        host(cng, "Windows CNG: 47 registered algorithms; post-quantum: ML-DSA, ML-KEM", "context", "OS crypto API (Windows CNG)"),
        host("Windows key storage providers (ncrypt.dll)", "key storage provider: Microsoft Platform Crypto Provider",
             "context", "crypto library provider", evidence="NCryptEnumStorageProviders"),
        host("Windows TLS (Schannel) key-exchange groups", "TLS (Windows Schannel): classical key exchange only",
             "quantum-vulnerable", "key establishment", "high", "Get-TlsEccCurve"),
        host("/proc/crypto", "kernel algorithm: ecdsa-nist-p256", "quantum-vulnerable", "kernel crypto API", "high", "/proc/crypto name=ecdsa-nist-p256"),
    ]
    report = write_report(tmp_path / "r", fs)
    (report / "evaluation.json").write_text(json.dumps({"assets": [
        {"name": "key storage provider: Microsoft Platform Crypto Provider", "asset_type": "library"}]}))
    cbom = build_cbom(load_run(report, host="h"))
    assert validate(cbom)[0] == "valid"
    by_name = {c["name"]: c for c in cbom["components"]}
    rsa_labels = next(p["value"] for p in by_name["RSA"]["properties"] if p["name"] == "veloce:qsearch_name")
    assert "Windows CNG algorithm: RSA" in rsa_labels                 # code use and OS registration: one RSA
    assert by_name["ECDH"]["cryptoProperties"]["oid"] == "1.3.132.1.12"
    assert by_name["ML-KEM"]["cryptoProperties"]["algorithmProperties"]["primitive"] == "kem"
    assert "ECDSA" in by_name
    assert by_name["key storage provider: Microsoft Platform Crypto Provider"]["type"] == "library"
    assert by_name["TLS (Windows Schannel): classical key exchange only"]["cryptoProperties"]["assetType"] == "protocol"
    assert not any(n.startswith("Windows CNG") for n in by_name)
    host_props = {p["name"]: p["value"] for p in cbom["metadata"]["properties"]}
    assert host_props["veloce:host:windows_cng"].startswith("47 registered algorithms")


def test_moved_code_is_not_a_new_finding(tmp_path):
    """A finding in a source file is identified by its line's text: code that
    moved to another line keeps its ID; an edited line is new."""
    from desktop.veloce_connect.history import History

    def line(n, text, alg="RSA"):
        return dict(finding("C:\\p\\a.c", alg, line=n), detail=f'pattern "RSA_": {text}')

    history = History(tmp_path / "h", retention=10)
    first = load_run(write_report(tmp_path / "r1", [line(10, "RSA_generate_key(2048);"),
                                                    line(20, "RSA_generate_key(2048);"),
                                                    line(30, "RSA_free(k);")], generated=1000), host="h")
    history.record(first)
    # Three lines inserted above: every line number moves; one line edited.
    second = load_run(write_report(tmp_path / "r2", [line(13, "RSA_generate_key(2048);"),
                                                     line(23, "RSA_generate_key(2048);"),
                                                     line(33, "RSA_free(key);")], generated=2000), host="h")
    diff = history.record(second)
    assert (diff["new_findings"], diff["resolved_findings"]) == (1, 1)
    assert diff["new"][0]["line"] == 33 and diff["resolved"][0]["line"] == 30
    assert len({f.fid for f in second.findings}) == 3      # two identical lines stay two findings


def test_the_first_scan_after_the_id_change_is_not_a_flood(tmp_path):
    """A previous run recorded with line-number IDs is compared by file and
    line, so the upgrade does not show every finding as new."""
    from desktop.veloce_connect.history import History
    history = History(tmp_path / "h", retention=10)
    fs = [dict(finding("C:\\p\\a.c", "RSA", line=n), detail=f'pattern "RSA_": RSA_x({n});') for n in (1, 2, 3)]
    old = load_run(write_report(tmp_path / "r1", fs, generated=1000), host="h")
    history.record(old)
    # Rewrite the stored run as an earlier version wrote it: old IDs, no id_scheme.
    import gzip
    run_dir = next((tmp_path / "h" / "runs").iterdir())
    from desktop.veloce_connect.model import finding_id
    with gzip.open(run_dir / "index.json.gz", "rt") as handle:
        rows = list(json.load(handle).values())
    legacy = {finding_id(raw): row for raw, row in zip(fs, rows)}
    with gzip.open(run_dir / "index.json.gz", "wt") as handle:
        json.dump(legacy, handle)
    summary = json.loads((run_dir / "summary.json").read_text())
    summary.pop("id_scheme")
    (run_dir / "summary.json").write_text(json.dumps(summary))
    diff = history.record(load_run(write_report(tmp_path / "r2", fs, generated=2000), host="h"))
    assert (diff["new_findings"], diff["resolved_findings"]) == (0, 0)


def test_a_new_qsearch_build_is_flagged_in_the_changes(tmp_path):
    from desktop.veloce_connect.history import History
    history = History(tmp_path / "h", retention=10)
    fs = [finding("C:\\p\\a.c", "RSA", line=3)]
    history.record(load_run(write_report(tmp_path / "r1", fs, generated=1000), host="h"), extra={"scanner_sha256": "aa"})
    same = history.record(load_run(write_report(tmp_path / "r2", fs, generated=2000), host="h"), extra={"scanner_sha256": "aa"})
    newer = history.record(load_run(write_report(tmp_path / "r3", fs, generated=3000), host="h"), extra={"scanner_sha256": "bb"})
    unknown = history.record(load_run(write_report(tmp_path / "r4", fs, generated=4000), host="h"))
    assert (same["scanner_changed"], newer["scanner_changed"], unknown["scanner_changed"]) == (False, True, False)


def test_every_signature_curve_has_a_primitive():
    """AQtive Guard maps algorithms by primitive; "unknown" would be ignored.
    Ed448 is in AQtive Guard's signature list and qSearch reports it."""
    from desktop.veloce_connect.cbom import _algorithm_properties, canonical_name
    for label, oid in (("Ed25519", "1.3.101.112"), ("Ed448", "1.3.101.113")):
        props, got = _algorithm_properties(canonical_name(label))
        assert props["primitive"] == "signature" and got == oid
    assert canonical_name("Windows CNG algorithm: ED448") == "Ed448"
