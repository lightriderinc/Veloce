# qSearch: scan schedule, dated reports, What changed, and Migrate

Everything below lives on the **qSearch** page of Veloce Desktop.

| Section | What it does |
|---|---|
| **Scan schedule** (next to Scan scope) | On/off switch and **Scan every** N minutes, hours, days or weeks (15 minutes to 366 days, default 24 hours). Saving the schedule also registers a background task, so scans run while Veloce Desktop is closed: on Windows Task Scheduler task `\Lightrider\Veloce qSearch`, on Linux a systemd user timer, on macOS a launchd agent. Shows the background task, the last scan and the next scan. Until a schedule is saved, the default runs only while Veloce is open. |
| **Dated reports** | Every scan writes its own folder: `Documents\Veloce Reports\qsearch-YYYYMMDD-HHMMSS\`. The newest 10 are kept (set `keep_reports` in `desktop.json` to change this). |
| **What changed since the last scan** (below the metric cards) | New and resolved findings, the change in readiness, algorithms that appeared or disappeared, the newest findings with their file and line, and a readiness trend over the last 30 scans. |
| **Skipped automatically** (in Scan scope) | qSearch skips Veloce's own folders without any setting: a source copy (`qsearch/src/patterns.rs` and `desktop/veloce_desktop.py`), a `qsearch` crate, an unpacked package (`bin/qsearch.exe` with `bin/veloce.exe`) and an install (`Veloce.exe` with `_internal`), plus earlier report folders and scan reports or CBOMs saved as single files (recognised by content: a CycloneDX BOM with cryptographic assets, or a findings list with qSearch classifications). A folder chosen as a scan root is always scanned whole. `qsearch-run.log` counts them (`skipped_veloce_folders`, `skipped_report_files`) and lists each skipped Veloce folder (`skipped_veloce_folder:`); the Scan scope row shows the list on hover. |
| **Skip folder** (in Scan scope) | Folders inside the scope that are not scanned: copies of a project, vendored code, test data. Passed to qSearch as `--skip`; with a qSearch before 1.4 the app leaves their findings out instead. |
| **Reports kept** (in Scan schedule) | How many dated report folders to keep (2 to 500, default 10), with the size of the latest report and the total. |
| **Network discovery** (near the bottom) | Choose **Listen to network traffic** or **Scan a network range** from the Discovery list; each shows its own form and its own results. See below. |
| **External endpoints (TLS)** (at the bottom of the page) | Checks whether listed servers agree to post-quantum key exchange; see below. |
| **Migrate CBOM** (below All findings) | Sends the scan to the Light Rider PQC platform, Splunk, Microsoft Sentinel, SonarQube, Cloudflare R2, or a CBOM file. Choose one **Destination** from the list to see its settings, **Test** and **After every scan**; the send button (for example **Send to Splunk**) sends now. The list marks destinations that are set up, and the line beside it names those sent to after every scan. |

## What is in a report folder

| File | Content |
|---|---|
| `scan-summary.txt` | Date and time (local and UTC), computer, what started the scan, scope, counts, readiness, changes since the previous scan |
| `cbom.cdx.json` | The CycloneDX 1.6 CBOM qSearch writes (`qsearch/src/cbom.rs`, see `docs/cbom-interoperability.md`), published unchanged. It includes the external TLS check, the algorithms registered with Windows CNG under their standard names, and no evidence from names that appear only in comments or documentation. |
| `cbom.qsearch.cdx.json` | Only with a qSearch before 1.4: that scanner's sparse CBOM, kept beside the CBOM Veloce Desktop rebuilt from the findings |
| `changes.json` | Machine-readable changes since the previous scan |
| `tls-check.json` | Only when external endpoints are listed: the result of the post-quantum TLS check for each endpoint |
| `findings.json`, `evaluation.json`, `findings.csv`, `m2302-inventory.json`, `workbook-*.csv`, `executive-summary.txt`, `qsearch-run.log` | qSearch output, unchanged |

**qSearch skips** earlier qSearch report folders (a folder holding three or more report file names) and Veloce's own output files (the SonarQube report and CBOM exports), which name every algorithm; `qsearch-run.log` counts them. Without this, a scan of `C:\` counts every earlier report again. Veloce Desktop applies the same rule to the findings of an older qSearch; the "All findings" tag shows how many it left out.

**A new qSearch build is flagged.** Each scan records a fingerprint (SHA-256) of the `qsearch` executable. When it differs from the previous scan's, What changed says so: some new or resolved findings then come from new detection rules, not from the computer.

**Moved code is not new.** A finding in a source file is identified by the file, the algorithm and the text of its line, not by the line number: inserting lines above it does not make it "new" in What changed; editing the line does. The first scan after this change is compared by file and line, once.

**Private keys.** A file holding a PEM private key (`BEGIN RSA/EC/DSA PRIVATE KEY`, any file name, including `.key`) is a finding, and the CBOM has one `private-key` entry per key file, linked to its algorithm.

**Mentions are not uses.** A name only in a comment, a docstring or a Markdown/text file is reported with classification `context` and provenance "mentioned in a comment" or "mentioned in documentation". It is listed at the end of All findings as "mentioned only" and counted apart; it is not an asset, not in the CBOM, and not in What changed.

## How scheduled scans run

* The background task runs `Veloce.exe --scan-once`. When running from source, it runs `pythonw.exe desktop\veloce_desktop.py --scan-once`. This does one scan, writes the report, sends to every destination with **After every scan** on, then exits. Each run is logged to `%LOCALAPPDATA%\Lightrider\Veloce\logs\scheduled-scan.log`.
* The task runs as you while you are signed in, including when the screen is locked. It runs at low priority with no window and never starts two scans at once. While a scan runs, Windows does not put the computer to sleep for being idle (closing the lid or choosing Sleep still sleeps).
* **Off or asleep.** A computer that is shut down runs nothing. A scan missed while the computer was off or asleep runs once, 10 minutes after it is back (not during start-up); Next scan shows that time. Missed scans are not repeated one by one.
* **Wake to scan (Windows, off by default).** *While asleep: Wake the computer to scan when it is plugged in* adds a second task, `\Lightrider\Veloce qSearch (wake)`, with the same times: it wakes a sleeping computer and starts only on AC power, so a laptop on battery or in a bag stays asleep. Some laptops (Modern Standby) or power plans (wake timers off) ignore wake requests. launchd and systemd user timers cannot wake the computer without administrator rights, so the setting is not shown there.
* **Gaps.** When scheduled scans were missed, What changed and `scan-summary.txt` say so, for example "No scan from 10 Dec 00:48 to 10 Dec 17:01 (15 scheduled scans missed): the computer was off, asleep or signed out." `changes.json` has it as `gap` (`from_unix`, `to_unix`, `missed`). No gap is reported after the schedule was changed or while it was off.
* The open application uses the same lock, so it never scans at the same moment as the task, and it shows the task's results when they arrive. If the application scanned recently, the task skips its turn.
* The API key is re-checked by the task when a check is due. Without an active key the task logs "skipped" and exits.
* Task Scheduler repeats a task at most every 31 days. A longer schedule (up to 366 days) is checked daily, and the scan runs once the interval has passed.
* Switching the schedule **off** removes the task. With it off, scans only run on **Scan now**, on key activation, and on a scope change.
* `VELOCE_BACKGROUND_TASK=0` keeps Veloce from registering any task (the schedule then runs while Veloce is open). The test suite sets it.

## Network discovery

Two ways to find the cryptography on a network. Their latest results go into every scan's report (`network-discovery.json`, `findings.json`, `scan-summary.txt`) and the signed CBOM until **Clear** is clicked.

**Scan a network range** (no administrator rights needed). Enter addresses (`10.0.0.0/24`, `10.0.1.5-40`, host names; at most 4,096 addresses) and ports (default 443, 8443, 22, 636, 993, 995, 465, 5986, 3389; at most 32). Veloce connects to each one:

* an SSH server sends its version and key-exchange lists (KEXINIT): Veloce records whether it offers `mlkem768x25519-sha256` (or `sntrup761x25519-sha512`), the exchange a current OpenSSH client would agree, and its host-key types;
* anything else gets the same TLS 1.3 ClientHello as External endpoints (X25519MLKEM768 and the CNSA 2.0 groups): Veloce records the group the server chose and its certificate key.

No login is tried and no application data is sent. **Scan the range again with every qSearch scan** repeats it before each scan, scheduled ones included. Scan only networks you are allowed to scan. For the full ML-DSA, chain and CNSA 2.0 policy check of a server, add it under External endpoints.

**Listen to network traffic** (passive, like a network sensor). Choose 30 seconds to 5 minutes and **Start listening**; use network applications meanwhile.

* Windows: uses the built-in packet monitor `pktmon` (Windows 10 2004 or later). Windows asks for administrator approval once per capture.
* Linux: a raw socket on every interface; Veloce must run as root.
* Any system: **Read a capture file** from Wireshark or tcpdump (`.pcap`, `.pcapng`).

From each connection Veloce reads only the handshake: for TLS the ClientHello (server name, offered groups) and ServerHello (chosen group), plus the certificate and ServerKeyExchange for TLS 1.2; for QUIC (HTTP/3, which browsers use for many large sites) the same ClientHello and ServerHello inside the Initial packets, which RFC 9001 protects with keys derived from public values in the packet (any observer, Wireshark included, reads them the same way); for SSH both KEXINIT lists and from them the agreed key exchange and host key. No traffic is decrypted. Only connections that start during the capture are seen; when none is found, the result says what the capture held (TCP, UDP, QUIC packets, packets cut short). The capture file is deleted after reading; only the handshake summary is kept. A TLS 1.3 server certificate is encrypted in transit and is not read here (the range scan and External endpoints read it).

**Yours or external.** Traffic results are grouped by site: the registrable domain of each server name, from the Public Suffix List (the list browsers use to decide which names belong to one site), so `ads.google.com` and `www.google.com` are both `google.com`. Enter **Your organization's domains and networks** (for example `disa.mil, 10.0.0.0/8`); servers under them, and on private, loopback or link-local addresses, are yours and count as risk and readiness. Every other server is external: it stays in the report and the CBOM, classified `context` with the note "external server … listed for the inventory, not counted", because CISA's inventory strategy covers systems operated by or on behalf of the agency. What this computer offered as a client always counts. A browser page loads many third-party servers (ads, analytics, CDNs); they appear as external sites.

The results say who should upgrade: a server that chose a classical group although the client offered X25519MLKEM768 needs the server upgrade; when no client offered a post-quantum group, the clients do. Clients that offered only classical groups are listed separately.

## External endpoints (TLS)

The qSearch tab has a list of host names (for example `www.example.com` or `host:8443`). Each one gets two checks.

**Key exchange (always).** Veloce opens a TLS connection that offers the post-quantum key exchanges (X25519MLKEM768, as Chrome, Firefox and Cloudflare use, plus SecP384r1MLKEM1024, SecP256r1MLKEM768 and ML-KEM-1024/768) next to the classical groups, and records what the server chose. It stops after the server's first answer and sends no data. A second, ordinary connection reads the server certificate's key type.

* **Post-quantum key exchange** (or **Post-quantum ready** without the full check): TLS 1.3 and the server chose an ML-KEM group.
* **Quantum-vulnerable** (P1): the server chose a classical group (X25519, P-256) or only speaks TLS 1.2. Its RSA or EC certificate is also listed (P2, target ML-DSA).
* **Not reachable**: name not found, refused, or timed out. Listed in the scan summary, not counted as a finding.

**Authentication, certificate chain and policy (with OpenSSL 3.5 or later).** Veloce completes two real TLS 1.3 handshakes with the OpenSSL command-line program (Apache-2.0; ML-KEM and ML-DSA are built in) and shows, under each server:

| Line | What it says |
|---|---|
| Authentication | The signature the server used to prove who it is: ML-DSA-44/65/87 is post-quantum; RSA, ECDSA and EdDSA are quantum-vulnerable |
| Session | TLS version, cipher suite, key exchange of the open handshake |
| Chain | Whether the chain is trusted, and every certificate's key and signature. Trust comes from **Trusted CA file** (a `.pem` with one or more CA certificates, for a private or outside CA) or, when that is empty, the system store (on Windows the Windows certificate store) |
| Hybrid | A hybrid certificate: X9.146 (a classical key and signature plus an alternative post-quantum one in extensions) or a composite ML-DSA signature. OpenSSL checks only the classical signature of an X9.146 certificate |
| Policy | **CNSA 2.0** (default): TLS 1.3, TLS_AES_256_GCM_SHA384, ML-KEM-1024 or SecP384r1MLKEM1024, ML-DSA-87, trusted chain. **NIST post-quantum**: TLS 1.3, any ML-KEM group, any ML-DSA level. *Pass* means the server completed a handshake limited to the policy; *fail* lists what it misses |

Veloce looks for OpenSSL in this order: `VELOCE_OPENSSL` (full path to `openssl` or `openssl.exe`), an `openssl` folder bundled next to Veloce (`build-release.ps1 -OpenSslDir`), `PATH`, then `C:\Program Files\OpenSSL-Win64\bin`, FireDaemon OpenSSL 3 and Git for Windows. On Windows, any OpenSSL 3.5+ build works, for example `winget install ShiningLight.OpenSSL.Light`. Without OpenSSL 3.5 the page says so and only the key-exchange check runs. `VELOCE_PQC_TLS=0` turns the full check off.

**Check now** checks the list at once. Every scan, including scheduled scans, checks it again and adds the results to the report, the CBOM, "What changed" and every Migrate destination, so a server moving to ML-KEM or ML-DSA shows up as a change. The certificate finding carries the authentication, chain and policy result in its detail. The checks connect directly (they do not use a web proxy).

**Try it with a test server.** `pqc-tls-test/run_all.sh` (Linux or WSL) builds OpenSSL 3.5 and an ML-DSA-87 certificate chain under `pqc-work/pki`. Serve it with
`pqc-work/ossl-inst/bin/openssl s_server -accept 8443 -tls1_3 -cert pq-server.pem -key pq-server.key -cert_chain pq-inter.pem -groups MLKEM1024:SecP384r1MLKEM1024`, add `localhost:8443` in Veloce, and set **Trusted CA file** to `pq-root.pem` (copied to Windows): the row shows ML-DSA-87, a trusted 2-certificate chain and CNSA 2.0 pass.

## Migrate destinations

**Light Rider PQC platform (Dashboard).** Sends the scan to `https://pqc.lightriderinc.com/api/veloce/qsearch` with the Light Rider Cloud API key activated on the qSearch page (`lr_live_…`, from cloud.lightriderinc.com/settings/api-keys); there is nothing else to enter. The platform asks Light Rider Cloud who owns the key and shows the scan on that user's Dashboard, in the same Analytics, Findings, Fix plan and Inventory tabs as an online qSearch scan. Body: JSON `lightrider-qsearch-upload/1`, gzip-compressed; qSearch's own finding fields; comments and documentation (low confidence) are listed, not counted; up to 25,000 findings with at most 2,000 mentions. An EMS key (`lr_…` without `live_`/`test_`) cannot be used. Off by default: findings name files and this computer. Test checks the key without storing anything. For a dev or preview deployment, change **Platform address**; if that deployment is behind Vercel Authentication (Test says so), set `VELOCE_VERCEL_BYPASS` to the project's *Protection Bypass for Automation* secret (Vercel: Settings → Deployment Protection) before starting Veloce, and `VELOCE_LIGHTRIDER_API_KEY` to a key from the matching Light Rider Cloud (`lr_test_…` outside production).

| Destination | What is sent | Setup |
|---|---|---|
| **Splunk** | HTTP Event Collector events: `veloce:qsearch:scan`, `:asset`, `:finding`, `:change` | HEC URL and token. `integrations/splunk/searches.spl` has searches for readiness over time and new-crypto alerts. |
| **Microsoft Sentinel** | Rows in table `VeloceQSearch_CL` (Logs Ingestion API; Azure and Azure Government) | Run `integrations/sentinel/setup-sentinel.ps1` and enter what it prints. `queries.kql` has workbook and analytics-rule queries. |
| **SonarQube** | `veloce-sonar-issues.json` in the project folder: one SECURITY issue per quantum-vulnerable finding, on its file and line | Scan the project with `sonar-scanner -Dsonar.externalIssuesReportPaths=veloce-sonar-issues.json`. The project folder must be in the scan scope. |
| **CBOM file** | `veloce-cbom-<computer>-<UTC time>.cdx.json` in the export folder (default `Veloce Reports\CBOM exports`) | Import into a CBOM tool. (AQtive Guard import has not been tested end to end.) |
| **Cloudflare R2** | `<folder>/<computer>/<UTC time>/cbom.cdx.json` and `summary.json`, plus `<folder>/<computer>/latest/cbom.cdx.json` | Account ID, bucket, and an R2 API token with Object Read & Write on the bucket (access key ID and secret). Any S3-compatible storage works with **S3 endpoint** instead of the account ID. Free local test: `docker compose -f integrations/local/docker-compose.r2-local.yml up -d`, endpoint `http://localhost:8333`, bucket `veloce-cboms`, keys `veloce-local` / `veloce-local-secret`. |

**How much is sent:**
* **Send to …** sends the full set: quantum-vulnerable and PQC-ready findings.
* **After every scan** sends the full set the first time, then only the changes (a few KB per scan). If a delivery fails, the next one sends the full set again, so nothing is lost.

**Secrets** (HEC token, Sentinel client secret, R2 secret access key) are stored with Windows DPAPI for the signed-in user and are never shown again. The environment variables `VELOCE_SPLUNK_HEC_TOKEN`, `VELOCE_SENTINEL_CLIENT_SECRET` and `VELOCE_R2_SECRET_ACCESS_KEY` override the stored values.

TLS certificates are verified. For a server with a private CA, set **CA certificate file**. Untick **Verify the TLS certificate** only for a local test instance.

## Test it locally on Windows (no build needed)

You need Python 3.9 or later, and Veloce Desktop 1.3.0 installed (for `qsearch.exe`).

```powershell
cd <your Veloce checkout>
py -m pip install pytest "cyclonedx-python-lib[json-validation]"   # tests + CBOM schema check
$env:VELOCE_QSEARCH = "C:\Program Files\Veloce\_internal\bin\qsearch.exe"   # lets the end-to-end tests use it
py -m pytest tests\test_desktop.py tests\test_desktop_schedule.py tests\test_connect_engine.py

# Close the installed Veloce Desktop first (Quit Veloce), then:
py desktop\veloce_desktop.py
```
The app finds `qsearch.exe` in `C:\Program Files\Veloce\_internal\bin`. If it is somewhere else, set `$env:VELOCE_QSEARCH`. For scheduled runs, set it with `setx VELOCE_QSEARCH <path>`.

**30-minute test:**
1. qSearch → **Add folder** → `C:\veloce-demo`. First copy `integrations\demo\project\*` into that folder.
2. **Scan schedule** → switch on, **Scan every 30 minutes** → **Save**. Check the task with `schtasks /Query /TN "\Lightrider\Veloce qSearch"`.
3. Quit Veloce. Copy `integrations\demo\phase2\*` into `C:\veloce-demo`.
4. Wait for the next run, or trigger it now: `schtasks /Run /TN "\Lightrider\Veloce qSearch"`.
5. Open Veloce. **What changed** lists 3DES, DH, Ed25519, ML-KEM and X25519MLKEM768 as new, and readiness goes up. The new dated folder's `scan-summary.txt` says the scan was started by "schedule (background task)".

**Splunk and SonarQube locally:** copy `integrations\local\.env.example` to `.env`, fill it in, then run `docker compose up -d` in `integrations\local`. Splunk HEC is at `https://localhost:8088`; untick **Verify the TLS certificate** because the container's certificate is self-signed. SonarQube is at `http://localhost:9000`.

## Registered algorithms (Windows)

qSearch asks Windows which algorithms are registered with CNG (`BCryptEnumAlgorithms`, and a direct probe of ML-KEM, ML-DSA and SLH-DSA), which key storage providers are installed (software, TPM, smart card, HSM drivers), and which TLS key-exchange groups Schannel offers (`Get-TlsEccCurve`). Windows TLS is reported quantum-vulnerable until an ML-KEM hybrid group (`x25519_mlkem768`) is enabled. The qSearch page then shows how to enable it. On the page, the registered algorithms are one row per status; the findings and the CBOM keep each algorithm.

## Signed CBOMs

Every CBOM Veloce Desktop writes (the report folder's `cbom.cdx.json`, and so every copy Migrate sends) is signed by this computer, twice:

| Signature | Algorithm in the CBOM | Why |
|---|---|---|
| **ML-DSA-65** (FIPS 204) | `urn:oid:2.16.840.1.101.3.4.3.18` | Post-quantum: stays trustworthy when RSA and ECDSA no longer are. |
| **ECDSA P-256** with SHA-256 | `ES256` | Today's JSF and CycloneDX tools can check it. |

* **Format.** CycloneDX 1.6 `signature` (JSON Signature Format, multiple signatures): `{"signers": [ ... ]}`. Each signer signs the RFC 8785 canonical JSON of the whole CBOM, in which `signature` holds only that signer without its `value`. The ECDSA public key is in the signer (`publicKey`, JWK); JSF has no key type for ML-DSA, so its public key is in `metadata.properties` (`veloce:signing:ml-dsa-65:public-key`), inside the signed content. A signed CBOM still passes the strict CycloneDX 1.6 schema.
* **Keys.** Created on the first scan in the Microsoft Software Key Storage Provider for the signed-in user (`Lightrider Veloce CBOM signing ML-DSA-65`, `... ECDSA P-256`). Windows keeps them; they cannot be exported. Background scans use the same keys.
* **Key ID.** The first 32 hex digits of SHA-256 over the public key. The qSearch page shows both key IDs under *Cryptographic assets (CBOM)*, and `scan-summary.txt` and `signature-check.json` record them. Whoever receives a CBOM compares its key IDs with these: a valid signature proves the CBOM was not changed; the matching key ID proves which computer made it.
* **Check after signing.** Veloce verifies the signatures before it publishes the report. A CBOM that cannot be signed, or whose signature does not verify, is kept unsigned; the page and `signature-check.json` say why. The scan never fails because of signing.
* **Where ML-DSA is missing.** A Windows without post-quantum CNG signs with ECDSA P-256 only and says so. Linux and macOS do not sign yet.
* **Checking a CBOM.** `Veloce.exe --verify-cbom cbom.cdx.json` (from source: `py desktop\veloce_desktop.py --verify-cbom cbom.cdx.json`), or on any computer with Python and the `cryptography` package (version 47 or later for ML-DSA): `python signing.py cbom.cdx.json` with `desktop/veloce_connect/signing.py`, which has no other Veloce dependency. Exit code 0: every signature valid; 1: invalid or not signed; 3: a signature could not be checked there.
* `VELOCE_CBOM_SIGNING=0` turns signing off (the test suite sets it).

## Known limits

* Background scans need a signed-in user. Scans with everyone signed out are next.
* Name matching: whole names only, the longer name wins (`X25519MLKEM768` is not also `X25519`); comment detection is per language family and errs towards "used".
* Signed CBOMs are next.
