# Veloce Desktop on Windows: quick start

Veloce Desktop is a click-to-run application for Windows 10 and 11 (x86-64).
No build tools are required.

## 1. Download

From the GitHub Releases page, download one of:

| File | Use |
|---|---|
| `veloce-<version>-windows-x86_64.msi` | Installer. Adds `Veloce Desktop` to the Start Menu. |
| `veloce-<version>-windows-x86_64.zip` | Portable. Extract anywhere and run `Veloce.exe`. |
| `SHA256SUMS-windows-x86_64.txt` | Checksums for the two files above. |

Verify the download in PowerShell before installing:

```powershell
Get-FileHash .\veloce-<version>-windows-x86_64.msi -Algorithm SHA256
Get-Content .\SHA256SUMS-windows-x86_64.txt
```

The two hash values must match.

## 2. Install or extract

Double-click the MSI, accept the license, and keep the default folder
(`C:\Program Files\Veloce`). Leave `Launch Veloce Desktop` checked on the
last page. The portable ZIP needs no installation: extract it and
double-click `Veloce.exe`.

Current builds are not yet signed with a publisher certificate. Windows
SmartScreen therefore shows a warning on first launch; choose `More info`
and then `Run anyway`. Signed builds will remove this step.

## 3. Run

Veloce Desktop starts a local service on this computer only and opens its
own window (it uses Microsoft Edge for the window; without it, the page
opens as a tab of your default browser). Nothing listens on the network, and no scanned content leaves the
machine. The only outbound request is the API-key check with the Lightrider
EMS.

- **qSearch**: enter your Lightrider API key and click `Activate`. This is
  the only step that needs an internet connection. Discovery of this computer
  then starts by itself and repeats at every launch; use `Add folder` to
  include project folders. The page shows the cryptographic assets, their
  migration priority, and the recommended replacement. `Open report folder`
  shows the reports under `Documents\Veloce Reports\automatic`.
- **Key exchange**: this computer is one party of an ML-KEM-768 key
  exchange with a second computer that also runs Veloce Desktop. Choose
  **Start** on one and **Respond** on the other, move the two text messages
  by copy and paste or as saved files, and compare the confirmation code on
  both screens. It needs the Veloce FIPS runtime on both computers;
  discovery-only downloads show it as unavailable.
- **Dashboard**: this page shows live status only when the Veloce FIPS
  runtime (the agent) is installed. The Windows packages built so far are
  discovery-only, so it displays `Veloce agent is not running` and the
  cloud entropy switch is disabled. That is expected and not an error.

Click `Quit Veloce` in the sidebar to stop the local service.

## 4. Reports

Each scan writes a folder under `Documents\Veloce Reports`:

| File | Content |
|---|---|
| `executive-summary.txt` | Summary to read first |
| `findings.json`, `findings.csv` | Every finding |
| `cbom.cdx.json` | CycloneDX 1.6 cryptography bill of materials |
| `m2302-inventory.json` | OMB M-23-02 inventory fields |
| `workbook-discovery-findings.csv`, `workbook-scanning-log.csv` | Rows for the Light Rider CBOM workbook |

## 5. Command line (optional)

The scanner and CLI are inside the application folder:

```powershell
cd "C:\Program Files\Veloce\_internal\bin"
.\qsearch.exe scan C:\path\to\project --out C:\reports\project
.\qsearch.exe system --out C:\reports\host
```

Run the second command from an elevated PowerShell for full host coverage.

## FIPS status of this package

Discovery-only packages contain no cryptographic module and make no FIPS
claim. The Veloce FIPS runtime for Windows is delivered separately and, until
the wolfCrypt certificate lists the Windows operating environment, reports
`pending_publication` rather than a validated-deployment claim.
