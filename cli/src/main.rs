// Veloce CLI (spec 7): operator commands over the authenticated local IPC
// channel. Crypto-free thin client; machine-readable output is never
// polluted by the banner (spec 7.3).
mod sha256;

use std::env;
use std::io::IsTerminal;
#[cfg(unix)]
use std::io::{Read, Write};
#[cfg(unix)]
use std::os::unix::net::UnixStream;
use std::process::Command;

const VERSION: &str = "1.3.0";
const BANNER: &str = r#"
  _   _  ____  __     ___    ____  ____
 | | | || ___| | |   / _ \  / ___|| ___|
 | | | || |_   | |  | | | || |    | |_
 | |_| || __|  | |__| |_| || |___ | __|
  \___/ |____| |____|\___/  \____||____|
"#;

#[cfg(unix)]
fn socket_path() -> String {
    if let Ok(p) = env::var("VELOCE_SOCKET") {
        return p;
    }
    if let Ok(home) = env::var("HOME") {
        return format!("{}/.veloce/agent.sock", home);
    }
    "/run/veloce/agent.sock".to_string()
}

fn esc(s: &str) -> String {
    let mut out = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            '\n' => out.push_str("\\n"),
            c => out.push(c),
        }
    }
    out.push('"');
    out
}

#[cfg(unix)]
fn call(op: &str, params: &str) -> Result<String, String> {
    let path = socket_path();
    let mut s = UnixStream::connect(&path)
        .map_err(|e| format!("cannot connect to Veloce agent at {}: {}", path, e))?;
    let req = format!(
        "{{\"v\":1,\"id\":1,\"op\":{},\"params\":{}}}",
        esc(op),
        params
    );
    let len = (req.len() as u32).to_be_bytes();
    s.write_all(&len)
        .and_then(|_| s.write_all(req.as_bytes()))
        .map_err(|e| format!("send failed: {}", e))?;
    let mut hdr = [0u8; 4];
    s.read_exact(&mut hdr)
        .map_err(|e| format!("recv failed: {}", e))?;
    let n = u32::from_be_bytes(hdr) as usize;
    if n == 0 || n > (1 << 20) {
        return Err("invalid response frame".to_string());
    }
    let mut buf = vec![0u8; n];
    s.read_exact(&mut buf)
        .map_err(|e| format!("recv failed: {}", e))?;
    String::from_utf8(buf).map_err(|_| "invalid UTF-8 in response".to_string())
}

#[cfg(windows)]
fn pipe_path() -> String {
    env::var("VELOCE_PIPE").unwrap_or_else(|_| r"\\.\pipe\LightRider.PQC.v1".to_string())
}

#[cfg(windows)]
fn call(op: &str, params: &str) -> Result<String, String> {
    use std::ffi::{c_void, OsStr};
    use std::os::windows::ffi::OsStrExt;
    use std::ptr;

    type Handle = *mut c_void;
    const GENERIC_READ: u32 = 0x8000_0000;
    const GENERIC_WRITE: u32 = 0x4000_0000;
    const OPEN_EXISTING: u32 = 3;
    const INVALID_HANDLE_VALUE: Handle = -1isize as Handle;

    #[link(name = "kernel32")]
    extern "system" {
        fn CreateFileW(
            name: *const u16,
            access: u32,
            share: u32,
            security: *mut c_void,
            creation: u32,
            flags: u32,
            template: Handle,
        ) -> Handle;
        fn WaitNamedPipeW(name: *const u16, timeout_ms: u32) -> i32;
        fn ReadFile(
            handle: Handle,
            buffer: *mut c_void,
            bytes: u32,
            read: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn WriteFile(
            handle: Handle,
            buffer: *const c_void,
            bytes: u32,
            written: *mut u32,
            overlapped: *mut c_void,
        ) -> i32;
        fn CloseHandle(handle: Handle) -> i32;
        fn GetLastError() -> u32;
    }

    struct OwnedHandle(Handle);
    impl Drop for OwnedHandle {
        fn drop(&mut self) {
            unsafe {
                CloseHandle(self.0);
            }
        }
    }

    fn write_all(handle: Handle, data: &[u8]) -> Result<(), String> {
        let mut offset = 0usize;
        while offset < data.len() {
            let mut written = 0u32;
            let remaining = (data.len() - offset).min(u32::MAX as usize) as u32;
            let ok = unsafe {
                WriteFile(
                    handle,
                    data[offset..].as_ptr().cast(),
                    remaining,
                    &mut written,
                    ptr::null_mut(),
                )
            };
            if ok == 0 || written == 0 {
                return Err(format!("named-pipe write failed ({})", unsafe {
                    GetLastError()
                }));
            }
            offset += written as usize;
        }
        Ok(())
    }

    fn read_exact(handle: Handle, data: &mut [u8]) -> Result<(), String> {
        let mut offset = 0usize;
        while offset < data.len() {
            let mut read = 0u32;
            let remaining = (data.len() - offset).min(u32::MAX as usize) as u32;
            let ok = unsafe {
                ReadFile(
                    handle,
                    data[offset..].as_mut_ptr().cast(),
                    remaining,
                    &mut read,
                    ptr::null_mut(),
                )
            };
            if ok == 0 || read == 0 {
                return Err(format!("named-pipe read failed ({})", unsafe {
                    GetLastError()
                }));
            }
            offset += read as usize;
        }
        Ok(())
    }

    let path = pipe_path();
    let wide: Vec<u16> = OsStr::new(&path).encode_wide().chain(Some(0)).collect();
    unsafe {
        WaitNamedPipeW(wide.as_ptr(), 3_000);
    }
    let raw = unsafe {
        CreateFileW(
            wide.as_ptr(),
            GENERIC_READ | GENERIC_WRITE,
            0,
            ptr::null_mut(),
            OPEN_EXISTING,
            0,
            ptr::null_mut(),
        )
    };
    if raw == INVALID_HANDLE_VALUE {
        return Err(format!(
            "cannot connect to Veloce agent at {} ({})",
            path,
            unsafe { GetLastError() }
        ));
    }
    let handle = OwnedHandle(raw);
    let req = format!(
        "{{\"v\":1,\"id\":1,\"op\":{},\"params\":{}}}",
        esc(op),
        params
    );
    let mut frame = Vec::with_capacity(req.len() + 4);
    frame.extend_from_slice(&(req.len() as u32).to_be_bytes());
    frame.extend_from_slice(req.as_bytes());
    write_all(handle.0, &frame)?;
    let mut header = [0u8; 4];
    read_exact(handle.0, &mut header)?;
    let size = u32::from_be_bytes(header) as usize;
    if size == 0 || size > (1 << 20) {
        return Err("invalid response frame".to_string());
    }
    let mut body = vec![0u8; size];
    read_exact(handle.0, &mut body)?;
    String::from_utf8(body).map_err(|_| "invalid UTF-8 in response".to_string())
}

// Extracts a scalar field value from a flat JSON fragment (status line only;
// full parsing is left to the SDK).
fn extract<'a>(json: &'a str, key: &str) -> Option<&'a str> {
    let pat = format!("\"{}\":", key);
    let idx = json.find(&pat)? + pat.len();
    let rest = &json[idx..];
    if let Some(stripped) = rest.strip_prefix('"') {
        let end = stripped.find('"')?;
        Some(&stripped[..end])
    } else {
        let end = rest.find([',', '}'])?;
        Some(rest[..end].trim())
    }
}

fn print_banner(quiet: bool, json_mode: bool) {
    if quiet || json_mode || env::var("VELOCE_NO_BANNER").as_deref() == Ok("1") {
        return;
    }
    println!("{}", BANNER);
    println!("Lightrider Inc -- Veloce PQC SDK v{}", VERSION);
    match call("health", "{}") {
        Ok(resp) => {
            let approved = extract(&resp, "approved_mode").unwrap_or("unknown");
            let entropy = extract(&resp, "healthy").unwrap_or("unknown");
            let source = extract(&resp, "source_kind").unwrap_or("unknown");
            let entropy_label = if entropy != "true" {
                "FAILED"
            } else if source == "cpu-rdseed" {
                "RDSEED (health-tested)"
            } else {
                "OS DRBG (unvalidated chain)"
            };
            println!(
                "FIPS 140-3 #4718 | entropy: {} | approved mode: {}",
                entropy_label,
                if approved == "true" { "on" } else { "off" }
            );
        }
        Err(_) => println!("agent unreachable"),
    }
    println!();
}

fn run(op: &str, params: &str) {
    match call(op, params) {
        Ok(resp) => println!("{}", resp),
        Err(e) => {
            eprintln!("veloce: {}", e);
            std::process::exit(1);
        }
    }
}

fn usage() -> ! {
    eprintln!(
        "Veloce CLI {} (Lightrider Inc)\n\
         usage: veloce [--quiet|--json] <command>\n\n\
         commands:\n  \
         status            agent health\n  \
         version           component versions\n  \
         validation        per-item validation status\n  \
         self-test         run FIPS CASTs, entropy health, PQC self-test\n  \
         providers         crypto providers\n  \
         entropy           entropy providers incl. cloud mix-in state\n  \
         mixin <on|off>    enable/disable the cloud-entropy mix-in\n  \
         ems <on|off>      enable/disable the cloud EMS connection (mix-in requires on)\n  \
         policies          policy profiles\n  \
         cbom [cyclonedx]  export CBOM (default: records format)\n  \
         diag              write a redacted diagnostic bundle\n  \
         kex-demo          ML-KEM-768 key exchange transcript (fingerprints only)\n  \
         scan <path>       run qSearch source/cert discovery\n  \
         system-scan       inventory crypto modules on this host\n",
        VERSION
    );
    std::process::exit(2);
}

fn main() {
    let mut args: Vec<String> = env::args().skip(1).collect();
    let quiet = args.iter().any(|a| a == "--quiet");
    let json_mode = args.iter().any(|a| a == "--json");
    args.retain(|a| a != "--quiet" && a != "--json");
    if args.is_empty() {
        usage();
    }
    let is_tty = std::io::stdout().is_terminal();
    print_banner(quiet || !is_tty, json_mode);

    match args[0].as_str() {
        "status" => run("health", "{}"),
        "version" => run("version", "{}"),
        "validation" => run("validation_status", "{}"),
        "self-test" => run("run_fips_self_tests", "{}"),
        "providers" => run("list_crypto_providers", "{}"),
        "entropy" => run("list_entropy_providers", "{}"),
        "mixin" => {
            let state = args.get(1).map(String::as_str).unwrap_or("");
            let enabled = match state {
                "on" => true,
                "off" => false,
                _ => {
                    eprintln!("veloce mixin: expected on or off");
                    std::process::exit(2);
                }
            };
            run("set_entropy_mixin", &format!("{{\"enabled\":{}}}", enabled));
        }
        "ems" => {
            let state = args.get(1).map(String::as_str).unwrap_or("");
            let enabled = match state {
                "on" => true,
                "off" => false,
                _ => {
                    eprintln!("veloce ems: expected on or off");
                    std::process::exit(2);
                }
            };
            run("set_ems_mode", &format!("{{\"enabled\":{}}}", enabled));
        }
        "policies" => run("list_policy_profiles", "{}"),
        "cbom" => {
            let format = args.get(1).map(String::as_str).unwrap_or("records");
            run("export_cbom", &format!("{{\"format\":{}}}", esc(format)));
        }
        "diag" => run("generate_diagnostic_bundle", "{}"),
        "kex-demo" => kex_demo(),
        "scan" | "system-scan" => {
            let mode = if args[0] == "scan" { "scan" } else { "system" };
            let mut qargs: Vec<String> = vec![mode.to_string()];
            if mode == "scan" {
                let path = args.get(1).cloned().unwrap_or_else(|| {
                    eprintln!("veloce scan: path required");
                    std::process::exit(2);
                });
                qargs.push(path);
            }
            let qsearch = env::var("VELOCE_QSEARCH").unwrap_or_else(|_| {
                env::current_exe()
                    .ok()
                    .and_then(|p| p.parent().map(|d| d.join(qsearch_name())))
                    .filter(|p| p.exists())
                    .map(|p| p.display().to_string())
                    .unwrap_or_else(|| "qsearch".to_string())
            });
            let status = Command::new(&qsearch).args(&qargs).status();
            match status {
                Ok(st) => std::process::exit(st.code().unwrap_or(1)),
                Err(e) => {
                    eprintln!("veloce {}: cannot run {}: {}", args[0], qsearch, e);
                    std::process::exit(1);
                }
            }
        }
        _ => usage(),
    }
}

fn b64_encode(data: &[u8]) -> String {
    const T: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [chunk[0], *chunk.get(1).unwrap_or(&0), *chunk.get(2).unwrap_or(&0)];
        let n = (u32::from(b[0]) << 16) | (u32::from(b[1]) << 8) | u32::from(b[2]);
        out.push(T[(n >> 18) as usize & 63] as char);
        out.push(T[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 { T[(n >> 6) as usize & 63] as char } else { '=' });
        out.push(if chunk.len() > 2 { T[n as usize & 63] as char } else { '=' });
    }
    out
}

fn b64_decode(input: &str) -> Option<Vec<u8>> {
    let mut out = Vec::with_capacity(input.len() / 4 * 3);
    let mut buf: u32 = 0;
    let mut bits = 0;
    for c in input.bytes() {
        let v = match c {
            b'A'..=b'Z' => c - b'A',
            b'a'..=b'z' => c - b'a' + 26,
            b'0'..=b'9' => c - b'0' + 52,
            b'+' => 62,
            b'/' => 63,
            b'=' => continue,
            _ => return None,
        };
        buf = (buf << 6) | u32::from(v);
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

fn fingerprint(data: &[u8]) -> String {
    let mut h = sha256::Sha256::new();
    h.update(data);
    sha256::hex(&h.finalize())
}

// One agent operation of the key-exchange transcript: returns the response
// text and the round-trip time, or ends the command with the agent's error.
fn kex_call(op: &str, params: &str) -> (String, u128) {
    let started = std::time::Instant::now();
    let resp = match call(op, params) {
        Ok(r) => r,
        Err(e) => {
            eprintln!("veloce kex-demo: {}", e);
            std::process::exit(1);
        }
    };
    let elapsed = started.elapsed().as_micros();
    if extract(&resp, "ok") != Some("true") {
        eprintln!(
            "veloce kex-demo: {} failed: {}",
            op,
            extract(&resp, "message").unwrap_or("agent error")
        );
        std::process::exit(1);
    }
    (resp, elapsed)
}

fn kex_field(resp: &str, key: &str) -> Vec<u8> {
    match extract(resp, key).and_then(b64_decode) {
        Some(v) if !v.is_empty() => v,
        _ => {
            eprintln!("veloce kex-demo: agent response lacks {}", key);
            std::process::exit(1);
        }
    }
}

// ML-KEM-768 key exchange between two local parties (spec 6.4). Every
// cryptographic operation runs in the agent. Shared secrets are compared
// here and leave this process only as SHA-256 fingerprints; the private key
// never leaves the agent and is released at the end.
fn kex_demo() {
    // 1. Alice: key pair. The private key stays in the agent.
    let (resp, t_keygen) = kex_call("mlkem_generate_keypair", "{\"parameter_set\":768}");
    let public_key = kex_field(&resp, "public_key");
    let handle = extract(&resp, "private_key_handle").unwrap_or("").to_string();
    let handle_param = format!("\"private_key_handle\":{}", esc(&handle));

    // 2. Bob: encapsulate against Alice's public key.
    let (resp, t_encaps) = kex_call(
        "mlkem_encapsulate",
        &format!("{{\"public_key\":{}}}", esc(&b64_encode(&public_key))),
    );
    let ciphertext = kex_field(&resp, "ciphertext");
    let bob_secret = kex_field(&resp, "shared_secret");

    // 3. Alice: decapsulate Bob's ciphertext.
    let (resp, t_decaps) = kex_call(
        "mlkem_decapsulate",
        &format!(
            "{{{},\"ciphertext\":{}}}",
            handle_param,
            esc(&b64_encode(&ciphertext))
        ),
    );
    let alice_secret = kex_field(&resp, "shared_secret");

    // 4. Tamper check: one flipped ciphertext bit must not yield the secret
    //    (FIPS 203 implicit rejection returns an unrelated value).
    let mut tampered = ciphertext.clone();
    tampered[0] ^= 0x01;
    let (resp, t_tamper) = kex_call(
        "mlkem_decapsulate",
        &format!(
            "{{{},\"ciphertext\":{}}}",
            handle_param,
            esc(&b64_encode(&tampered))
        ),
    );
    let tampered_secret = kex_field(&resp, "shared_secret");

    let (_, _) = kex_call("release_key", &format!("{{{}}}", handle_param));

    println!(
        "{{\"format\":\"veloce-kex-demo/1\",\"algorithm\":\"ML-KEM-768\",\
         \"standard\":\"FIPS 203\",\"steps\":[\
         {{\"step\":1,\"actor\":\"alice\",\"operation\":\"generate key pair\",\
         \"elapsed_us\":{},\"public_key_bytes\":{},\"public_key_sha256\":\"{}\",\
         \"private_key\":\"opaque handle held by the agent\"}},\
         {{\"step\":2,\"actor\":\"bob\",\"operation\":\"encapsulate\",\
         \"elapsed_us\":{},\"ciphertext_bytes\":{},\"ciphertext_sha256\":\"{}\",\
         \"shared_secret_bytes\":{},\"shared_secret_sha256\":\"{}\"}},\
         {{\"step\":3,\"actor\":\"alice\",\"operation\":\"decapsulate\",\
         \"elapsed_us\":{},\"shared_secret_bytes\":{},\"shared_secret_sha256\":\"{}\"}},\
         {{\"step\":4,\"actor\":\"alice\",\"operation\":\"decapsulate tampered ciphertext\",\
         \"elapsed_us\":{},\"shared_secret_sha256\":\"{}\"}}],\
         \"secrets_match\":{},\"tamper_rejected\":{},\"key_released\":true}}",
        t_keygen,
        public_key.len(),
        fingerprint(&public_key),
        t_encaps,
        ciphertext.len(),
        fingerprint(&ciphertext),
        bob_secret.len(),
        fingerprint(&bob_secret),
        t_decaps,
        alice_secret.len(),
        fingerprint(&alice_secret),
        t_tamper,
        fingerprint(&tampered_secret),
        alice_secret == bob_secret,
        tampered_secret != bob_secret,
    );
    if alice_secret != bob_secret || tampered_secret == bob_secret {
        std::process::exit(1);
    }
}

fn qsearch_name() -> &'static str {
    if cfg!(windows) {
        "qsearch.exe"
    } else {
        "qsearch"
    }
}
