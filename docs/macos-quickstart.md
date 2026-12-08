# Veloce Desktop on macOS: quick start

Veloce Desktop is a click-to-run application for macOS 13 or later. No
build tools are required.

## 1. Download

From the GitHub Releases page, download `veloce-<version>-macos-arm64.dmg`
(Apple silicon) and `SHA256SUMS-macos-arm64.txt`. Verify in Terminal:

```bash
shasum -a 256 -c SHA256SUMS-macos-arm64.txt
```

## 2. Install

Open the DMG and drag `Veloce` to the `Applications` shortcut beside it.

## 3. Open

Open Veloce from Applications. What happens next depends on how the build
was signed; the file `How to open Veloce.txt` inside the DMG states which
case applies.

**Developer ID signed and notarized builds** open without a prompt.

**Ad-hoc signed builds** (the current 1.2.0 download) are blocked once by
Gatekeeper with the message "Apple could not verify Veloce is free of
malware". To allow the app:

1. Click `Done` on the message.
2. Open `System Settings`, choose `Privacy & Security`, scroll to
   `Security`, and click `Open Anyway` next to the Veloce entry.
3. Confirm with your password or Touch ID, then open Veloce again.

This is needed once per installation. Alternative in Terminal, before the
first launch:

```bash
xattr -dr com.apple.quarantine /Applications/Veloce.app
```

On macOS 14 and earlier, Control-click Veloce and choose `Open` instead.

## 4. Use

Veloce Desktop starts a local service on this computer only and opens its
own window (it uses Google Chrome or Microsoft Edge for the window; without it, the page
opens as a tab of your default browser). Nothing listens on the network, and no scanned content leaves the
machine. The only outbound request is the API-key check with the Lightrider
EMS.

- **qSearch**: enter your Lightrider API key and click `Activate`. This is
  the only step that needs an internet connection. Discovery of this computer
  then starts by itself; use `Add folder` to include project folders. The
  page shows the cryptographic assets, their migration priority, and the
  recommended replacement. `Open report folder` shows the reports under
  `Documents/Veloce Reports/automatic`.
- **Scan schedule** (on the qSearch page): set how often the scan repeats,
  from 15 minutes to 366 days; the default is every 24 hours. The line shows
  the time of the next scan. Scans run while Veloce is running, with the
  window open or closed, until `Quit Veloce`. A scan that came due while
  Veloce was closed runs at the next start. Turn the switch off to scan only
  with `Scan now`.
- **Key exchange**: this computer is one party of an ML-KEM-768 key
  exchange with a second computer that also runs Veloce Desktop. Choose
  **Start** on one and **Respond** on the other, move the two text messages
  by copy and paste or as saved files, and compare the confirmation code on
  both screens. It needs the Veloce FIPS runtime on both computers;
  discovery-only downloads show it as unavailable.
- **Dashboard**: live status appears only when the Veloce FIPS runtime (the
  agent) is installed. Discovery-only downloads show `Veloce agent is not
  running` and a disabled cloud entropy switch; that is expected.

Click `Quit Veloce` in the sidebar to stop the local service.

## FIPS status of this package

Discovery-only packages contain no cryptographic module and make no FIPS
claim. No wolfCrypt certificate lists a macOS operating environment, so a
macOS runtime never carries a validated-deployment claim.
