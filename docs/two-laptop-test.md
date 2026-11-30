# Veloce two-laptop test: agent, dashboard, and key exchange

This procedure tests Veloce with a running agent on two laptops and performs
one ML-KEM-768 key exchange between them through Veloce Desktop.

| Role | Laptop | Runtime used in this test |
|---|---|---|
| A | macOS (Apple silicon or Intel) | Native macOS runtime, built on the Mac |
| B | Windows 10 or 11, x86-64 (AMD or Intel) | Linux x86-64 release inside WSL2 |

Each laptop runs its own agent. The agents never connect to each other. Two
short text messages are moved between the laptops by the tester (chat, email,
shared folder, or USB drive).

## Status of this procedure

| Part | Verified |
|---|---|
| Linux x86-64 release: agent, dashboard, cloud entropy switch, key exchange between two separate agents | Run on Linux x86-64 from a clean extraction of the release archive |
| Laptop B inside WSL2 | Not yet run on a Windows laptop. It uses the same Linux release archive |
| Laptop A build with `scripts/build_macos.sh` | The script has its own smoke gate. This procedure has not been run end to end on a Mac |
| Native Windows runtime (no WSL2) | Not available. The build steps are in `docs/windows.md` and have not been run |

The Windows MSI, the Windows ZIP, and the macOS DMG from the
`Desktop discovery release` workflow contain no agent. They cannot run this
test: their dashboard reads `Veloce agent is not running` and their Key
exchange page reads `Not available`.

## Claims and limits

- macOS: no wolfCrypt certificate lists a macOS operational environment. The
  module loads and self-tests; there is no validated-deployment claim. On
  Apple silicon the seed source is `os-drbg` (no RDSEED instruction).
- WSL2: the agent is the Linux x86-64 build. WSL2 is not a tested
  configuration of certificate #4718. The dashboard row
  `Operating environment` is never marked as passed.
- The key exchange demonstrates the KEM. ML-KEM does not identify the other
  party; the confirmation code comparison in step 5.5 is what detects a
  replaced message.

## 1. What is needed

| Item | For | Source |
|---|---|---|
| `veloce-<version>-linux-x86_64.tar.gz` and `SHA256SUMS` | Laptop B | Lightrider release channel (built with `bash scripts/make_release.sh`) |
| Veloce repository checkout at the version under test | Laptop A | `git clone` |
| Licensed wolfSSL FIPS bundle `wolfssl-5.9.2-commercial-fips-linuxv5.2.1` | Laptop A | Lightrider private storage. Never publish or forward it |
| Lightrider EMS API key (`lr_...`) | Optional: step 4 and qSearch | `https://ems.lightriderinc.com/account`, section API keys |

Set the version once in every terminal used below:

```bash
export VELOCE_VERSION="1.3.0"
```

## 2. Laptop A (macOS): build and start

### 2.1 Tools

```bash
xcode-select --install          # skip if the command line tools are installed
curl --proto '=https' --tlsv1.2 -sSf https://sh.rustup.rs | sh
python3 --version               # 3.9 or later
```

### 2.2 Source and licensed bundle

```bash
git clone https://github.com/lightriderinc/Veloce.git
cd Veloce
bash scripts/setup_bundle.sh "/path/to/wolfssl-5.9.2-commercial-fips-linuxv5.2.1"
```

`setup_bundle.sh` links the bundle at `vendor/wolfssl`. The bundle stays on
the Mac; it is not part of any output of this test.

### 2.3 Build

```bash
bash scripts/build_macos.sh
```

Expected last lines:

```text
build_macos: smoke gate passed (module, PQC, agent boot, self-test)
build_macos: runtime bundle: build/dist/veloce-1.3.0-macos-arm64.tar.gz
build_macos: OK
```

On an Intel Mac the name ends in `x86_64`. A failure before the first line
stops the test: record the output.

### 2.4 Start the agent

```bash
"build/dist/veloce-${VELOCE_VERSION}-macos-$(uname -m)/bin/veloce-fire-up"
```

The launcher writes `~/.veloce/agent.json`, starts the agent, and prints the
status and self-test results. Check:

```bash
build/bin/veloce --json status
```

The output must contain `"approved_mode":true`.

### 2.5 Start Veloce Desktop

```bash
python3 desktop/veloce_desktop.py
```

A Veloce window opens (Google Chrome or Microsoft Edge draws it; without
either, a tab of the default browser opens). The terminal also prints the
local address. Leave this terminal open.

## 3. Laptop B (Windows): WSL2, agent, and desktop

### 3.1 Install WSL2 with Ubuntu

In PowerShell, run as administrator:

```powershell
wsl --install -d Ubuntu-24.04
```

Restart Windows when asked, open **Ubuntu** from the Start menu, and create
the Linux user. All remaining commands in this section run in the Ubuntu
terminal.

### 3.2 Check the processor seed source

```bash
grep -m1 -o rdseed /proc/cpuinfo
```

Expected output: `rdseed`. If the command prints nothing, WSL2 does not
expose RDSEED on this laptop; in step 3.4 start the agent with
`VELOCE_ENTROPY_SOURCE=os-drbg bin/veloce-fire-up` and record that the seed
source is the operating system DRBG.

### 3.3 Copy, verify, and extract the release

Replace `<windows-user>` with the Windows account name.

```bash
export VELOCE_VERSION="1.3.0"
mkdir -p ~/veloce && cd ~/veloce
cp "/mnt/c/Users/<windows-user>/Downloads/veloce-${VELOCE_VERSION}-linux-x86_64.tar.gz" .
cp "/mnt/c/Users/<windows-user>/Downloads/SHA256SUMS" .
sha256sum -c --ignore-missing SHA256SUMS
tar -xzf "veloce-${VELOCE_VERSION}-linux-x86_64.tar.gz"
cd "veloce-${VELOCE_VERSION}-linux-x86_64"
```

The command must print `veloce-<version>-linux-x86_64.tar.gz: OK`. Do not
continue on a mismatch.

### 3.4 Start the agent

```bash
bin/veloce-fire-up
```

Expected: one status line containing `"approved_mode":true`, one self-test
line containing `"casts":"pass"`, `"entropy_health":"pass` and
`"pqc_self_test":"pass"`, then:

```text
veloce-fire-up: running as PID <number>
veloce-fire-up: log: /home/<user>/.veloce/agent.log
```

### 3.5 Start Veloce Desktop

```bash
bin/veloce-desktop
```

The terminal prints one address of the form
`http://127.0.0.1:<port>/?token=<token>`. Copy it into Microsoft Edge on
Windows. WSL2 forwards `127.0.0.1` to Windows by default. Leave this
terminal open.

## 4. Check each laptop before the exchange

Do this on both laptops, on the **Dashboard** page.

| Check | Expected |
|---|---|
| Status line | `FIPS mode is on` with a green mark and `All checks passed.` |
| FIPS module | `wolfCrypt 5.2.1 · certificate #4718`, `Verified` |
| Entropy | `Healthy` |
| Post-quantum algorithms | `ML-KEM-768 · ML-DSA-65`, `Ready` |
| Operating environment | The name of this computer's system, with `Compare with certificate #4718`. Never green |
| Run self-tests | Message `Self-tests passed.`; under **Details**, `Self-tests: Passed at <time>` |
| Details | Library file, module SHA-256, `Module built on` (the build host, not this computer), PQC boundary statement |

Optional, cloud entropy. The agent needs the EMS API key. Stop the agent,
start it again with the key, then turn on the **Cloud entropy** switch:

```bash
kill "$(cat "$HOME/.veloce/agent.pid")"
VELOCE_EMS_API_KEY="lr_your_key" bin/veloce-fire-up     # Laptop B
```

On Laptop A use the launcher path from step 2.4 in place of
`bin/veloce-fire-up`. The key is written to `~/.veloce/agent.json` (readable
by the owner only) and is kept at later starts. Expected within one minute
of turning the switch on: `Connected, last packet <n> s ago`. With no key or
an invalid key the line reads
`Problem: EMS returned HTTP 401: unauthorized: invalid Light Rider API key`;
local cryptography continues.

## 5. Key exchange between the two laptops

Open the **Key exchange** page on both laptops. Either laptop can start. The
steps below use Laptop A as the starting party.

| Step | Laptop | Action | Expected |
|---|---|---|---|
| 5.1 | A | Select **Start**. Click **Create key pair** | Box 1 fills with one line beginning `VELOCE-KEX1.PK.` (1603 characters). Below it: `1184 bytes` and a SHA-256 fingerprint |
| 5.2 | A | Click **Copy** and send the text to Laptop B, or click **Save file** and deliver `veloce-public-key.txt` | Message `Copied.` or a downloaded file |
| 5.3 | B | Select **Respond**. Paste the text into box 1, or click **Open file**. Click **Create reply** | Box 2 fills with one line beginning `VELOCE-KEX1.CT.` (1475 characters). A confirmation code appears, for example `B69B-996A-B8D3`. Shared secret: `32 bytes` |
| 5.4 | B | Click **Copy** or **Save file** (`veloce-ciphertext.txt`) and send it to Laptop A | |
| 5.5 | A | Paste the text into box 2, or click **Open file**. Click **Derive secret** | A confirmation code appears. Shared secret: `32 bytes`. Box 1 is cleared: the key pair is released |
| 5.6 | A and B | Compare the two confirmation codes | The codes are identical |

Pass criterion: the codes in step 5.6 are identical. Line breaks or spaces
added by the transport (for example by an email client) do not matter.

The shared secret is never displayed or sent. Each laptop derives it inside
its own agent; the code is a hash of the secret with a fixed label.

## 6. Negative checks

Run these after one successful exchange. Each must give the stated result.

| Check | Action | Expected |
|---|---|---|
| Damaged message | Repeat 5.1 to 5.3, but delete four characters from the middle of the public-key text before **Create reply** | `The message is incomplete or was altered; copy it again.` No reply is produced |
| Wrong box | On the starting laptop paste the public-key text into box 2 and click **Derive secret** | `A ciphertext message is expected here.` |
| Not a message | Paste any other text and click **Create reply** | `This text is not a Veloce key-exchange message.` |
| Reply for another key pair | On A create a key pair, then create a second one. On B answer the first public key. On A enter that reply | A code appears on A and differs from the code on B. Different codes mean the exchange failed |
| Single use | After step 5.5, try to use the same key pair again | **Derive secret** is disabled until **Create key pair** is clicked again |

## 7. The same exchange on the command line

The page runs these commands. They can be used without the desktop. On
Laptop B run them in the release directory; on Laptop A replace `bin/veloce`
with `build/bin/veloce`.

```bash
# Starting laptop
bin/veloce --json kex-offer
#   copy the value of "message" to the other laptop
#   keep the value of "private_key_handle" (it never leaves this laptop)

# Responding laptop
bin/veloce --json kex-respond 'VELOCE-KEX1.PK....'
#   copy the value of "message" back; note "confirmation_code"

# Starting laptop
bin/veloce --json kex-finish 'vlk-<handle>' 'VELOCE-KEX1.CT....'
#   "confirmation_code" must equal the responder's code
```

## 8. Stop and clean up

```bash
# Desktop: click Quit Veloce in the sidebar, or press Ctrl+C in its terminal.
kill "$(cat "$HOME/.veloce/agent.pid")"      # stop the agent
rm -rf "$HOME/.veloce"                       # remove the configuration and log
```

On Laptop B, `wsl --shutdown` in PowerShell stops WSL2. The Veloce directory
under `~/veloce` can then be removed.

## 9. Result record

| Item | Laptop A | Laptop B |
|---|---|---|
| System and processor | | |
| Veloce version and commit | | |
| Seed source (`rdseed` or `os-drbg`) | | |
| Dashboard status line | | |
| Self-tests | | |
| Cloud entropy state line (optional) | | |
| Confirmation code | | |
| Codes identical (yes or no) | | |
| Negative checks as expected (5 of 5) | | |

## Troubleshooting

| Symptom | Cause and action |
|---|---|
| Dashboard: `Veloce agent is not running` | The agent is not started or was stopped. Run the launcher again (step 2.4 or 3.4). Details shows the raw error |
| `veloce-fire-up: agent exited during startup` | Read the log lines printed above the message. On Laptop B check step 3.2 |
| Key exchange page: `Not available` | The desktop was started from a discovery-only package. Start it as in step 2.5 or 3.5 |
| `The agent no longer holds this key pair. Create a new one.` | The agent restarted between steps 5.1 and 5.5. Start again at 5.1 |
| The address does not open in Edge on Laptop B | Use the full address including `?token=`. If WSL2 localhost forwarding is disabled in `.wslconfig`, enable it and run `wsl --shutdown` |
| Cloud entropy: `Problem: ...401` | The API key is not an EMS key or was revoked. Create one at the address in section 1 |
