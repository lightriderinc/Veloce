<p align="center"><img src="assets/branding/veloce-256.png" alt="Veloce" width="96"></p>

# Veloce, the Lightrider Inc PQC SDK

Veloce V1 delivers two products in one SDK:

- **qSearch**: cryptographic discovery (source code, dependencies,
  certificates) producing a CBOM: JSON, CSV, CycloneDX 1.6, OMB M-23-02
  inventory fields, executive summary.
- **Crypto core**: a local agent embedding the wolfCrypt FIPS 140-3 module
  (CMVP certificate #4718, module v5.2.1) seeded exclusively by the
  Lightrider local entropy provider (CPU RDSEED hardware entropy with
  SP 800-90B RCT/APT health tests on every seed block, fail-closed), with
  ML-KEM-768 and ML-DSA-65 provided beside the FIPS boundary, consumed from
  a pure-Python SDK and a CLI over authenticated local IPC. Optional cloud entropy from the
  Lightrider EMS (signed packets, verified locally, mixed as the DRBG nonce
  with zero credited entropy) is off by default with a zero-network-traffic
  guarantee; `veloce ems on` and `veloce mixin on` enable it.

The authoritative implementation spec is
[`plan/veloce-engineering-guide.pdf`](plan/veloce-engineering-guide.pdf).

## Availability

The current Veloce release is publicly downloadable and free to use under
the included Lightrider Inc license; no client subscription is required for
this archived version. Download ready-to-run packages from the GitHub
Releases page (https://github.com/lightriderinc/Veloce/releases); no build
step is required: the Linux x86-64 archive is the full runtime with the
wolfCrypt FIPS module as object code (`bin/veloce-fire-up`), and the Windows
MSI/ZIP and macOS DMG are discovery-only desktop builds. Windows
instructions: [`docs/windows-quickstart.md`](docs/windows-quickstart.md). Future managed services, enterprise features,
support, updates, or client releases may require a paid subscription.
"Publicly downloadable" does not mean OSI open source and does not override
the terms in [`LICENSE`](LICENSE).

## Build and test (Linux x86-64)

```
bash scripts/run_gates.sh
```

Builds the FIPS module from the licensed bundle, the PQC provider, the
agent, qSearch and the CLI, then runs the release-gate battery (spec 9).
Expected final line: `ALL GATES GREEN`. See docs/quickstart.md for usage
(Python SDK, CLI, and direct wolfSSL integration) and docs/STATUS.md for
gate-by-gate status and recorded deviations.

## Discovery commands (qSearch)

```
build/bin/qsearch system --out host-inventory     # crypto modules on this host
build/bin/qsearch scan <path> --out <dir>         # source tree + certificates
build/bin/veloce system-scan                      # same host scan, via the CLI
sudo build/bin/qsearch system --out host-inventory   # full process coverage
```

Console output is the client-facing summary only: finding counts, the
quantum-vulnerable algorithms, and the next commands to run. Runtime detail
(durations, files seen, skip counts) goes to `<out>/qsearch-run.log`.

Reports written to the output directory:

| File | Purpose |
|---|---|
| `executive-summary.txt` | client summary |
| `workbook-discovery-findings.csv` | rows for Light_Rider_CBOM_Template_Updated.xlsx, sheet "Discovery Findings" (exact column match) |
| `workbook-scanning-log.csv` | one row for sheet "Scanning Log" |
| `findings.json` | canonical findings (pretty-printed) |
| `findings.csv` | flat findings table |
| `cbom.cdx.json` | CycloneDX 1.6 CBOM, validated against the official schema (`docs/cbom-interoperability.md`) |
| `m2302-inventory.json`, `m2302-inventory.csv` | OMB M-23-02 Section II inventory items, per the CISA strategy for automated discovery and inventory tools (`docs/cisa-acdi-alignment.md`) |
| `qsearch-run.log` | runtime detail for this run |

Merge the agent's runtime validation records into a scan with
`build/bin/veloce cbom > agent-cbom.json` followed by
`--merge-agent-cbom agent-cbom.json`.

## Repository layout (spec 10.1 traceability)

| Path | Implements |
|---|---|
| `plan/` | Engineering plan (authoritative spec) |
| `vendor/wolfssl` | Licensed wolfSSL FIPS bundle (symlink; confidential, never published) |
| `scripts/` | Appendix A build recipes, gate runner, release assembly |
| `agent/` | C++17 Veloce agent (spec 5, 8) |
| `ipc/` | IPC protocol v1 (spec 3, 8) |
| `python/` | Pure-Python SDK, 17 public functions (spec 7.1) |
| `cli/` | Rust CLI (spec 7) |
| `qsearch/` | Rust discovery engine + CBOM outputs (spec 4) |
| `tests/` | Gate battery G0-G4 (spec 9) |
| `examples/` | SDK walkthrough; TLS sample pair lands at S3 |
| `desktop/` | local qSearch UI and live FIPS validation dashboard |
| `installer/` | Linux systemd, Windows MSI, and macOS DMG inputs |
| `cbom/` | CBOM field mapping to the Light Rider workbook (Appendix B) |
| `docs/` | quickstart, status, platform guides (Windows, macOS), desktop releases, Zenodo release guide |
| `assets/branding/` | brand mark (`veloce.svg`), rendered icons and installer artwork, ASCII banner (spec 7.3) |

The manual two-host ML-DSA/ML-KEM interoperability procedure is in
[`docs/two-server-manual-test.md`](docs/two-server-manual-test.md).

## Desktop UI (Windows and macOS)

Veloce Desktop provides qSearch (enabled by a Lightrider API key, then run
automatically, with a CBOM and evaluation view), an ML-KEM-768 key-exchange
page, and a live FIPS/PQC validation dashboard in a clean, system-appearance-aware interface built on
the Lightrider gradient palette. Native builders produce a Windows
executable/ZIP/MSI and a macOS app/DMG. See
[`docs/desktop-releases.md`](docs/desktop-releases.md) for full-runtime and
discovery-only build instructions and the platform certification boundaries,
[`docs/windows.md`](docs/windows.md) for the Windows runtime build and
launcher, and [`docs/macos.md`](docs/macos.md) for macOS.

qSearch also runs on a schedule (any interval from 15 minutes to 366 days,
through the operating-system scheduler, so also while the application is closed), keeps
every scan as a dated report with a validated CycloneDX 1.6 CBOM, shows what
changed since the previous scan, and migrates results to Splunk, Microsoft
Sentinel, SonarQube and CBOM tools such as SandboxAQ AQtive Guard. See
[`docs/qsearch-schedule-and-migrate.md`](docs/qsearch-schedule-and-migrate.md).

## Releasing

Release packages must be built natively on their target operating system.
`scripts/make_release.sh` creates the **Linux x86-64** archive; it is not the
Windows release builder and running it from Windows may invoke WSL.

### Linux x86-64

```
bash scripts/make_release.sh    # object-code archive + wheel + checksums
```

### Windows x86-64

Use PowerShell, not Bash or WSL. Install Python 3, the stable Rust MSVC
toolchain, and the desktop build dependency, then build the discovery-only
portable ZIP:

```powershell
py -3 -m pip install -r desktop\requirements-build.txt
.\installer\windows\build-release.ps1 `
    -Version 1.2.0 `
    -DiscoveryOnly `
    -SkipMsi
```

The ZIP is written to `build\dist\veloce-1.2.0-windows-x86_64.zip`.
For MSI output, install WiX Toolset 5.0.2 (`dotnet tool install --global wix
--version 5.0.2`) and omit `-SkipMsi`; the script also writes
`build\dist\SHA256SUMS-windows-x86_64.txt`. Add `-CertificateThumbprint`
to Authenticode-sign the executables and MSI. A full-runtime Windows package
also requires the approved native Windows runtime inputs; see
[`docs/desktop-releases.md`](docs/desktop-releases.md) for the required
layout and certification boundary and [`docs/windows.md`](docs/windows.md)
for the runtime build.

Publication steps (DOI-versioned, all platforms): docs/zenodo-release-guide.md.
Zenodo reads [`.zenodo.json`](.zenodo.json) when a GitHub Release is archived.

The Linux client archive is self-contained for runtime: it includes the
Veloce agent and CLI, the versioned wolfCrypt FIPS shared library as object
code, the PQC provider shared library, build records, and `bin/veloce-fire-up`.
Clients do not receive the licensed wolfSSL source, vendor/build source trees,
Git history, or internal engineering plan. After extracting the archive:

```bash
bin/veloce-fire-up
```

The optional pure-Python SDK wheel and demonstration are also included.
Python modules are inherently inspectable; omit the wheel and Python example
from an SDK-free runtime delivery if the client does not need the Python
API.

```bash
VELOCE_INCLUDE_PYTHON_SDK=0 bash scripts/make_release.sh
```

`bin/veloce-fire-up` remains a small readable bootstrap script; it contains
configuration/startup glue, not the Veloce or wolfSSL implementation.

## License

Veloce ships under the Lightrider Inc commercial license (LICENSE),
wrapping the wolfSSL commercial agreement: wolfCrypt is distributed as
object code only, never as source, with wolfSSL's authorization to ship the
FIPS module inside Lightrider-branded releases. Attribution: built with
wolfCrypt (FIPS 140-3 certificate #4718). See THIRD_PARTY_NOTICES.md.

The `wolfssl-5.9.2-commercial-fips-linuxv5.2.1/` bundle and `vendor/` are
confidential licensed material: never commit, publish, or redistribute them
(enforced by .gitignore and scripts/make_release.sh).
