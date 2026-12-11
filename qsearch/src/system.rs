// Native host collectors (spec 4.1: certificate discovery in OS stores,
// endpoint/config review): inventory crypto modules present on this machine.
//
// Linux sources, all local and offline:
//   - shared crypto libraries from the dynamic-linker cache (ldconfig -p)
//     and the standard library directories, fingerprinted with SHA-256
//   - kernel crypto algorithms (/proc/crypto) and FIPS mode
//     (/proc/sys/crypto/fips_enabled)
//   - SSH host keys and sshd configuration (/etc/ssh)
//   - the system certificate store (/etc/ssl/certs, /etc/pki)
//   - TLS/crypto policy files (/etc/ssl/openssl.cnf, /etc/crypto-policies)
//   - running processes with crypto libraries mapped (/proc/*/maps)
//
// Windows additionally observes CNG/CryptoAPI libraries, system FIPS policy,
// the LocalMachine root store, the algorithms and key storage providers
// registered with CNG, and the TLS groups Schannel offers (wincng.rs). macOS observes Security.framework,
// available dylibs, and the SystemRoot Keychain. Platform blind spots are
// emitted as findings instead of being silently hidden.
use crate::sha256;
use crate::Finding;
#[cfg(any(target_os = "linux", target_os = "macos"))]
use std::collections::BTreeSet;
use std::fs;
use std::path::Path;
use std::path::PathBuf;
use std::process::Command;

// (needle in file name, product, classification, risk)
#[cfg(any(target_os = "linux", target_os = "macos"))]
const LIB_PATTERNS: &[(&str, &str)] = &[
    ("libcrypto", "OpenSSL libcrypto"),
    ("libssl", "OpenSSL libssl"),
    ("libgnutls", "GnuTLS"),
    ("libgcrypt", "libgcrypt"),
    ("libnss3", "Mozilla NSS"),
    ("libnettle", "Nettle"),
    ("libhogweed", "Nettle (public key)"),
    ("libsodium", "libsodium"),
    ("libmbedtls", "Mbed TLS"),
    ("libmbedcrypto", "Mbed TLS (crypto)"),
    ("libwolfssl", "wolfSSL"),
    ("libkrb5", "MIT Kerberos"),
    ("libssh", "libssh"),
    ("libcryptsetup", "cryptsetup (LUKS)"),
    ("libargon2", "Argon2"),
];

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn lib_product(file_name: &str) -> Option<&'static str> {
    LIB_PATTERNS
        .iter()
        .find(|(needle, _)| {
            file_name.starts_with(needle) && file_name[needle.len()..].starts_with(['.', '-'])
        })
        .map(|(_, product)| *product)
}

fn file_sha256(path: &Path) -> Option<String> {
    let data = fs::read(path).ok()?;
    let mut h = sha256::Sha256::new();
    h.update(&data);
    Some(sha256::hex(&h.finalize()))
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

// Duration of each host collector, for the run log.
static TIMINGS: std::sync::Mutex<Vec<(&'static str, u128)>> = std::sync::Mutex::new(Vec::new());

#[allow(dead_code)]
fn timed(name: &'static str, findings: &mut Vec<Finding>, collector: fn(&mut Vec<Finding>)) {
    let started = std::time::Instant::now();
    collector(findings);
    if let Ok(mut timings) = TIMINGS.lock() {
        timings.push((name, started.elapsed().as_millis()));
    }
}

pub fn timings() -> Vec<(&'static str, u128)> {
    TIMINGS.lock().map(|t| t.clone()).unwrap_or_default()
}

fn push(
    findings: &mut Vec<Finding>,
    asset: String,
    algorithm: String,
    service: &str,
    classification: &str,
    risk: &str,
    evidence: String,
    detail: String,
) {
    findings.push(Finding {
        asset,
        algorithm,
        service: service.to_string(),
        classification: classification.to_string(),
        risk: risk.to_string(),
        evidence,
        detail,
        provenance: "directly observed".to_string(),
        confidence: "high".to_string(),
        last_observed: now(),
        collector: "host".to_string(),
        ..Default::default()
    });
}

// --------------------------------------------------------------- libraries

#[cfg(target_os = "linux")]
fn collect_libraries(findings: &mut Vec<Finding>) {
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();

    // Dynamic-linker cache first: authoritative list of resolvable libs.
    if let Ok(out) = Command::new("ldconfig").arg("-p").output() {
        for line in String::from_utf8_lossy(&out.stdout).lines() {
            if let Some(path) = line.rsplit(" => ").next() {
                let path = PathBuf::from(path.trim());
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if lib_product(name).is_some() {
                        if let Ok(real) = fs::canonicalize(&path) {
                            seen.insert(real);
                        } else {
                            seen.insert(path);
                        }
                    }
                }
            }
        }
    }
    // Standard directories as a fallback sweep.
    for dir in [
        "/lib",
        "/lib64",
        "/usr/lib",
        "/usr/lib64",
        "/usr/local/lib",
        "/opt/veloce/lib",
    ] {
        collect_lib_dir(Path::new(dir), 0, &mut seen);
    }

    for path in seen {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let product = lib_product(&name).unwrap_or("crypto library");
        let fp = file_sha256(&path).unwrap_or_default();
        push(
            findings,
            path.display().to_string(),
            format!("library: {} ({})", product, name),
            "crypto library provider",
            "context",
            "medium",
            if fp.is_empty() {
                "unreadable".to_string()
            } else {
                format!("sha256:{}", fp)
            },
            format!("shared crypto library installed at {}", path.display()),
        );
    }
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
fn collect_lib_dir(dir: &Path, depth: u32, seen: &mut BTreeSet<PathBuf>) {
    if depth > 3 {
        return;
    }
    let entries = match fs::read_dir(dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        if path.is_dir() {
            collect_lib_dir(&path, depth + 1, seen);
        } else if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
            if lib_product(name).is_some() && (name.contains(".so") || name.ends_with(".dylib")) {
                if let Ok(real) = fs::canonicalize(&path) {
                    seen.insert(real);
                }
            }
        }
    }
}

// ------------------------------------------------------------------ kernel

#[cfg(target_os = "linux")]
fn classify_kernel_alg(name: &str) -> Option<(&'static str, &'static str)> {
    // (classification, risk)
    let n = name.to_lowercase();
    if n.starts_with("mldsa") || n.starts_with("ml-dsa") || n.starts_with("mlkem") || n.starts_with("ml-kem") {
        return Some(("pqc-ready", "info"));
    }
    if n == "rsa"
        || n.starts_with("pkcs1")
        || n.starts_with("ecdsa")
        || n.starts_with("ecdh")
        || n.starts_with("dh")
        || n.starts_with("curve25519")
        || n.starts_with("ed25519")
    {
        Some(("quantum-vulnerable", "high"))
    } else if n.starts_with("des") || n == "arc4" || n.starts_with("md5") || n.starts_with("md4") {
        Some(("quantum-vulnerable", "medium"))
    } else {
        None // symmetric/hash primitives: inventoried in detail only
    }
}

#[cfg(target_os = "linux")]
fn collect_kernel(findings: &mut Vec<Finding>) {
    if let Ok(fips) = fs::read_to_string("/proc/sys/crypto/fips_enabled") {
        let on = fips.trim() == "1";
        push(
            findings,
            "/proc/sys/crypto/fips_enabled".to_string(),
            format!(
                "kernel FIPS mode: {}",
                if on { "enabled" } else { "disabled" }
            ),
            "operating environment",
            "context",
            "info",
            format!("value={}", fips.trim()),
            "Linux kernel FIPS mode flag".to_string(),
        );
    }
    let text = match fs::read_to_string("/proc/crypto") {
        Ok(t) => t,
        Err(_) => return,
    };
    let mut names: BTreeSet<String> = BTreeSet::new();
    let mut count = 0u32;
    for line in text.lines() {
        if let Some(name) = line.strip_prefix("name") {
            let name = name.trim_start_matches([' ', ':']).trim();
            count += 1;
            names.insert(name.to_string());
        }
    }
    for name in &names {
        if let Some((class, risk)) = classify_kernel_alg(name) {
            push(
                findings,
                "/proc/crypto".to_string(),
                format!("kernel algorithm: {}", name),
                "kernel crypto API",
                class,
                risk,
                format!("/proc/crypto name={}", name),
                "algorithm registered with the Linux kernel crypto API".to_string(),
            );
        }
    }
    push(
        findings,
        "/proc/crypto".to_string(),
        format!(
            "kernel crypto API: {} registered algorithm entries \
                 ({} unique names)",
            count,
            names.len()
        ),
        "kernel crypto API",
        "context",
        "info",
        "/proc/crypto".to_string(),
        "full list retained in the kernel; quantum-vulnerable entries \
         reported individually"
            .to_string(),
    );
}

// --------------------------------------------------------------------- ssh
// OpenSSH keeps host keys and sshd_config in one directory: /etc/ssh on Linux
// and macOS, %ProgramData%\ssh on Windows. Shared collector.

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn ssh_dir() -> PathBuf {
    #[cfg(target_os = "windows")]
    {
        std::env::var_os("ProgramData")
            .map(PathBuf::from)
            .unwrap_or_else(|| PathBuf::from(r"C:\ProgramData"))
            .join("ssh")
    }
    #[cfg(not(target_os = "windows"))]
    {
        PathBuf::from("/etc/ssh")
    }
}

#[cfg(any(target_os = "linux", target_os = "macos", target_os = "windows"))]
fn collect_ssh(findings: &mut Vec<Finding>) {
    let dir = ssh_dir();
    let entries = match fs::read_dir(&dir) {
        Ok(e) => e,
        Err(_) => return,
    };
    for entry in entries.flatten() {
        let path = entry.path();
        let name = path
            .file_name()
            .unwrap_or_default()
            .to_string_lossy()
            .to_string();
        if name.ends_with(".pub") {
            if let Ok(text) = fs::read_to_string(&path) {
                let mut fields = text.split_whitespace();
                let keytype = fields.next().unwrap_or("");
                let (alg, class, risk) = match keytype {
                    "ssh-rsa" => ("SSH host key: RSA", "quantum-vulnerable", "high"),
                    t if t.starts_with("ecdsa-sha2") => {
                        ("SSH host key: ECDSA", "quantum-vulnerable", "high")
                    }
                    "ssh-ed25519" => ("SSH host key: Ed25519", "quantum-vulnerable", "high"),
                    "ssh-dss" => ("SSH host key: DSA", "quantum-vulnerable", "high"),
                    _ => ("SSH host key: unrecognized type", "context", "medium"),
                };
                let bits = fields
                    .next()
                    .and_then(crate::b64_decode)
                    .map(|blob| crate::x509::ssh_key_bits(keytype, &blob))
                    .unwrap_or(0);
                push(
                    findings,
                    path.display().to_string(),
                    alg.to_string(),
                    "authentication (SSH host identity)",
                    class,
                    risk,
                    format!("{} ({})", path.display(), keytype),
                    if bits > 0 {
                        format!("SSH daemon host key; {}-bit key", bits)
                    } else {
                        "SSH daemon host key".to_string()
                    },
                );
                if let Some(last) = findings.last_mut() {
                    last.key_bits = bits;
                }
            }
        }
    }
    // sshd_config algorithm lines, when readable.
    let config = dir.join("sshd_config");
    if let Ok(text) = fs::read_to_string(&config) {
        for (i, line) in text.lines().enumerate() {
            let t = line.trim();
            if t.starts_with("KexAlgorithms")
                || t.starts_with("Ciphers")
                || t.starts_with("HostKeyAlgorithms")
                || t.starts_with("MACs")
            {
                push(
                    findings,
                    config.display().to_string(),
                    format!("sshd policy: {}", t.chars().take(120).collect::<String>()),
                    "encrypted connection (SSH)",
                    "context",
                    "medium",
                    format!("{}:{}", config.display(), i + 1),
                    "explicit SSH algorithm policy".to_string(),
                );
            }
        }
    }
}

// Public key algorithms and key lengths of a set of certificates, as one
// line for the detail of a certificate store finding.
#[cfg(any(target_os = "linux", target_os = "windows"))]
#[derive(Default)]
struct KeyTally(
    std::collections::BTreeMap<String, u32>,
    std::collections::BTreeSet<Vec<u8>>, // certificates already counted
);

#[cfg(any(target_os = "linux", target_os = "windows"))]
impl KeyTally {
    fn add(&mut self, der: &[u8]) {
        // A store lists one certificate under several names.
        if !self.1.insert(der.to_vec()) {
            return;
        }
        let label = match crate::x509::parse(der) {
            Some(c) if !c.key_algorithm.is_empty() => {
                let alg = if c.key_algorithm.starts_with("EC ") { "EC" } else { c.key_algorithm.as_str() };
                if !c.curve.is_empty() {
                    format!("{} {}", alg, c.curve)
                } else if c.key_bits > 0 {
                    format!("{}-{}", alg, c.key_bits)
                } else {
                    alg.to_string()
                }
            }
            _ => "unrecognized".to_string(),
        };
        *self.0.entry(label).or_default() += 1;
    }

    #[cfg(target_os = "linux")]
    fn add_pem(&mut self, text: &str) {
        let mut rest = text;
        while let Some(start) = rest.find("-----BEGIN CERTIFICATE-----") {
            let after = &rest[start + 27..];
            let end = match after.find("-----END CERTIFICATE-----") {
                Some(e) => e,
                None => break,
            };
            if let Some(der) = crate::b64_decode(&after[..end]) {
                self.add(&der);
            }
            rest = &after[end..];
        }
    }

    fn summary(&self) -> String {
        if self.0.is_empty() {
            return String::new();
        }
        let parts: Vec<String> = self.0.iter().map(|(k, n)| format!("{} x{}", k, n)).collect();
        format!("{} distinct certificates, public keys: {}", self.1.len(), parts.join(", "))
    }
}

// ------------------------------------------------------------ cert stores

#[cfg(target_os = "linux")]
fn collect_cert_stores(findings: &mut Vec<Finding>) {
    for store in ["/etc/ssl/certs", "/etc/pki/tls/certs"] {
        let dir = Path::new(store);
        let entries = match fs::read_dir(dir) {
            Ok(e) => e,
            Err(_) => continue,
        };
        let mut count = 0u32;
        let mut tally = KeyTally::default();
        for entry in entries.flatten() {
            let path = entry.path();
            if path.is_file() || fs::metadata(&path).map(|m| m.is_file()).unwrap_or(false) {
                if let Ok(text) = fs::read_to_string(&path) {
                    if text.contains("-----BEGIN CERTIFICATE-----") {
                        count += 1;
                        // A bundle file repeats the single-certificate files.
                        if text.matches("-----BEGIN CERTIFICATE-----").count() == 1 {
                            tally.add_pem(&text);
                        }
                    }
                }
            }
        }
        if count > 0 {
            push(
                findings,
                store.to_string(),
                format!("OS certificate store: {} certificates", count),
                "authentication (trust anchors)",
                "context",
                "info",
                store.to_string(),
                format!(
                    "system trust store (trust anchors issued by third parties); {}",
                    tally.summary()
                ),
            );
        }
    }
}

// ---------------------------------------------------------------- configs

#[cfg(target_os = "linux")]
fn collect_configs(findings: &mut Vec<Finding>) {
    for cfg in [
        "/etc/ssl/openssl.cnf",
        "/etc/crypto-policies/config",
        "/etc/crypto-policies/state/current",
    ] {
        if let Ok(text) = fs::read_to_string(cfg) {
            let first = text
                .lines()
                .find(|l| {
                    let t = l.trim();
                    !t.is_empty() && !t.starts_with('#')
                })
                .unwrap_or("")
                .trim();
            push(
                findings,
                cfg.to_string(),
                format!(
                    "crypto policy file ({})",
                    if first.is_empty() { "present" } else { first }
                ),
                "endpoint configuration",
                "context",
                "info",
                cfg.to_string(),
                "system-wide TLS/crypto configuration".to_string(),
            );
        }
    }
    if let Ok(out) = Command::new("openssl").arg("version").output() {
        let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !v.is_empty() {
            push(
                findings,
                "openssl (PATH)".to_string(),
                format!("tool: {}", v),
                "crypto library provider",
                "context",
                "info",
                "openssl version".to_string(),
                "OpenSSL command-line tool present".to_string(),
            );
        }
    }
}

// -------------------------------------------------------------- processes

#[cfg(target_os = "linux")]
fn collect_processes(findings: &mut Vec<Finding>) {
    let proc_dir = match fs::read_dir("/proc") {
        Ok(d) => d,
        Err(_) => return,
    };
    let mut denied = 0u32;
    for entry in proc_dir.flatten() {
        let name = entry.file_name().to_string_lossy().to_string();
        if !name.chars().all(|c| c.is_ascii_digit()) {
            continue;
        }
        let maps = match fs::read_to_string(format!("/proc/{}/maps", name)) {
            Ok(m) => m,
            Err(_) => {
                denied += 1;
                continue;
            }
        };
        let comm = fs::read_to_string(format!("/proc/{}/comm", name))
            .unwrap_or_default()
            .trim()
            .to_string();
        let mut libs: BTreeSet<&'static str> = BTreeSet::new();
        for line in maps.lines() {
            if let Some(pos) = line.find('/') {
                let path = &line[pos..];
                if let Some(fname) = Path::new(path).file_name().and_then(|n| n.to_str()) {
                    if let Some(product) = lib_product(fname) {
                        libs.insert(product);
                    }
                }
            }
        }
        if !libs.is_empty() {
            let products: Vec<&str> = libs.into_iter().collect();
            push(
                findings,
                format!("process {} (pid {})", comm, name),
                format!("process crypto usage: {}", products.join(", ")),
                "active cryptography (loaded library)",
                "context",
                "medium",
                format!("/proc/{}/maps", name),
                "crypto libraries mapped into a running process".to_string(),
            );
        }
    }
    let running_as_root = fs::read_to_string("/proc/self/status")
        .ok()
        .and_then(|text| {
            text.lines()
                .find(|line| line.starts_with("Uid:"))
                .and_then(|line| line.split_whitespace().nth(1))
                .and_then(|uid| uid.parse::<u32>().ok())
        })
        == Some(0);
    if denied > 0 || !running_as_root {
        push(
            findings,
            "/proc".to_string(),
            format!(
                "process scan: {} processes unreadable; non-root scans \
                     cannot guarantee full process coverage",
                denied
            ),
            "coverage limitation",
            "context",
            "info",
            "/proc/*/maps".to_string(),
            "blind spot reported explicitly (spec 4.5)".to_string(),
        );
    }
}

#[cfg(target_os = "linux")]
pub fn collect(findings: &mut Vec<Finding>) {
    timed("libraries", findings, collect_libraries);
    timed("kernel", findings, collect_kernel);
    timed("ssh", findings, collect_ssh);
    timed("certificate_stores", findings, collect_cert_stores);
    timed("configuration", findings, collect_configs);
    timed("processes", findings, collect_processes);
}

#[cfg(target_os = "windows")]
fn collect_windows_libraries(findings: &mut Vec<Finding>) {
    let windows = std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"));
    let system32 = windows.join("System32");
    let libraries = [
        ("bcrypt.dll", "Windows CNG BCrypt provider"),
        ("ncrypt.dll", "Windows CNG NCrypt provider"),
        ("crypt32.dll", "Windows CryptoAPI certificate provider"),
    ];
    for (name, product) in libraries {
        let path = system32.join(name);
        if !path.is_file() {
            continue;
        }
        let fp = file_sha256(&path).unwrap_or_default();
        push(
            findings,
            path.display().to_string(),
            format!("library: {} ({})", product, name),
            "crypto library provider",
            "context",
            "medium",
            if fp.is_empty() {
                "unreadable".to_string()
            } else {
                format!("sha256:{}", fp)
            },
            "Windows system cryptography library".to_string(),
        );
    }
}

#[cfg(target_os = "windows")]
fn collect_windows_policy(findings: &mut Vec<Finding>) {
    let key = r"HKLM\SYSTEM\CurrentControlSet\Control\Lsa\FipsAlgorithmPolicy";
    if let Ok(output) = Command::new("reg.exe")
        .args(["query", key, "/v", "Enabled"])
        .output()
    {
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            let enabled = text.lines().any(|line| {
                line.contains("Enabled") && (line.contains("0x1") || line.trim_end().ends_with("1"))
            });
            push(
                findings,
                key.to_string(),
                format!(
                    "Windows system FIPS policy: {}",
                    if enabled { "enabled" } else { "disabled" }
                ),
                "operating environment",
                "context",
                "info",
                "registry value Enabled".to_string(),
                "Operating-system policy is not proof that a particular ".to_string()
                    + "application module is in approved mode",
            );
        }
    }
}

// Windows certificate stores, read through CryptoAPI (crypt32). A system
// store is the union Windows itself uses: the registry, group policy and
// enterprise locations. Read-only; nothing is added, removed or fetched.
#[cfg(target_os = "windows")]
mod certstore {
    use std::ffi::c_void;

    #[repr(C)]
    struct CertContext {
        encoding_type: u32,
        encoded: *const u8,
        encoded_len: u32,
        info: *const c_void,
        store: *mut c_void,
    }

    #[link(name = "crypt32")]
    extern "system" {
        fn CertOpenStore(
            provider: *const u8,
            encoding_type: u32,
            crypt_prov: usize,
            flags: u32,
            para: *const c_void,
        ) -> *mut c_void;
        fn CertEnumCertificatesInStore(
            store: *mut c_void,
            previous: *const CertContext,
        ) -> *const CertContext;
        fn CertCloseStore(store: *mut c_void, flags: u32) -> i32;
    }

    const CERT_STORE_PROV_SYSTEM_W: usize = 10;
    const CERT_STORE_OPEN_EXISTING_FLAG: u32 = 0x0000_4000;
    const CERT_STORE_READONLY_FLAG: u32 = 0x0000_8000;
    pub const CURRENT_USER: u32 = 0x0001_0000;
    pub const LOCAL_MACHINE: u32 = 0x0002_0000;

    // DER certificates of one system store; None when it cannot be opened.
    pub fn certificates(location: u32, name: &str) -> Option<Vec<Vec<u8>>> {
        let wide: Vec<u16> = name.encode_utf16().chain(std::iter::once(0)).collect();
        // SAFETY: the provider constant and a NUL-terminated UTF-16 store
        // name are what CertOpenStore documents for a system store. Each
        // context returned by the enumeration is valid until the next call,
        // which frees it; its bytes are copied before that call. The store
        // is closed once the enumeration has returned NULL.
        unsafe {
            let store = CertOpenStore(
                CERT_STORE_PROV_SYSTEM_W as *const u8,
                0,
                0,
                location | CERT_STORE_OPEN_EXISTING_FLAG | CERT_STORE_READONLY_FLAG,
                wide.as_ptr() as *const c_void,
            );
            if store.is_null() {
                return None;
            }
            let mut certs = Vec::new();
            let mut context = CertEnumCertificatesInStore(store, std::ptr::null());
            while !context.is_null() {
                let c = &*context;
                if !c.encoded.is_null() && c.encoded_len > 0 {
                    certs.push(std::slice::from_raw_parts(c.encoded, c.encoded_len as usize).to_vec());
                }
                context = CertEnumCertificatesInStore(store, context);
            }
            CertCloseStore(store, 0);
            Some(certs)
        }
    }
}

// Trust anchors: one finding with the count and the key types. They are
// issued by third parties, so they are context, not migration work.
#[cfg(target_os = "windows")]
fn collect_windows_cert_store(findings: &mut Vec<Finding>) {
    match certstore::certificates(certstore::LOCAL_MACHINE, "Root") {
        Some(certs) => {
            let mut tally = KeyTally::default();
            for der in &certs {
                tally.add(der);
            }
            push(
                findings,
                "Windows LocalMachine Root certificate store".to_string(),
                format!("OS certificate store: {} observed certificates", certs.len()),
                "authentication (trust anchors)",
                "context",
                "info",
                r"Windows certificate store LocalMachine\Root".to_string(),
                format!(
                    "Windows trust store (trust anchors issued by third parties); {}",
                    tally.summary()
                ),
            );
        }
        None => push(
            findings,
            r"Windows certificate store LocalMachine\Root".to_string(),
            "the certificate store could not be opened".to_string(),
            "coverage limitation",
            "context",
            "info",
            "CertOpenStore".to_string(),
            "trust anchors of this computer are not in the report".to_string(),
        ),
    }
}

// Certificates that identify this computer or this user (the Personal
// stores): one finding each, with the key algorithm and its length.
#[cfg(target_os = "windows")]
fn collect_windows_identity_certs(findings: &mut Vec<Finding>) {
    let mut seen: std::collections::BTreeSet<Vec<u8>> = std::collections::BTreeSet::new();
    for (store, location) in [
        (r"LocalMachine\My", certstore::LOCAL_MACHINE),
        (r"CurrentUser\My", certstore::CURRENT_USER),
    ] {
        let certs = match certstore::certificates(location, "My") {
            Some(certs) => certs,
            None => {
                push(
                    findings,
                    format!("Windows certificate store {}", store),
                    "the certificate store could not be opened".to_string(),
                    "coverage limitation",
                    "context",
                    "info",
                    "CertOpenStore".to_string(),
                    "certificates of this store are not in the report".to_string(),
                );
                continue;
            }
        };
        for der in certs {
            if !seen.insert(der.clone()) {
                continue;
            }
            let mut finding = crate::certificate_finding(
                &der,
                format!("Windows certificate store {}", store),
                format!("certificate in the Windows {} store", store),
                now(),
                "host",
            );
            // One asset per certificate: the store and the start of its
            // SHA-256 fingerprint.
            let short: String = finding.evidence.chars().take(23).collect();
            finding.asset = format!("{} ({})", finding.asset, short);
            findings.push(finding);
        }
    }
}

#[cfg(target_os = "windows")]
pub fn collect(findings: &mut Vec<Finding>) {
    timed("libraries", findings, collect_windows_libraries);
    timed("fips_policy", findings, collect_windows_policy);
    timed("trust_stores", findings, collect_windows_cert_store);
    timed("personal_certificates", findings, collect_windows_identity_certs);
    timed("ssh", findings, collect_ssh);
    // Registered CNG algorithms and key storage providers, and the TLS
    // key-exchange groups Schannel offers (wincng.rs).
    timed("cng_and_schannel", findings, crate::wincng::collect);
    if findings.is_empty() {
        push(
            findings,
            "Windows host".to_string(),
            "system inventory coverage limitation".to_string(),
            "coverage limitation",
            "context",
            "info",
            "native Windows collectors".to_string(),
            "No readable Windows crypto providers or certificate store were found".to_string(),
        );
    }
}

#[cfg(target_os = "macos")]
fn collect_macos_libraries(findings: &mut Vec<Finding>) {
    let candidates = [
        (
            "/System/Library/Frameworks/Security.framework/Security",
            "Apple Security framework",
        ),
        ("/usr/lib/libcrypto.dylib", "OpenSSL-compatible libcrypto"),
        ("/usr/local/lib/libcrypto.dylib", "OpenSSL libcrypto"),
        (
            "/opt/homebrew/opt/openssl/lib/libcrypto.dylib",
            "Homebrew OpenSSL libcrypto",
        ),
        ("/opt/veloce/lib/libwolfssl.dylib", "wolfSSL"),
    ];
    for (name, product) in candidates {
        let path = Path::new(name);
        if !path.is_file() {
            continue;
        }
        let fp = file_sha256(path).unwrap_or_default();
        push(
            findings,
            path.display().to_string(),
            format!("library: {}", product),
            "crypto library provider",
            "context",
            "medium",
            if fp.is_empty() {
                "unreadable".to_string()
            } else {
                format!("sha256:{}", fp)
            },
            "macOS cryptography library or framework".to_string(),
        );
    }

    // Sweep on-disk dylib locations with the shared crypto-library patterns.
    // Apple system libraries live inside the dyld shared cache and have no
    // on-disk file on modern macOS; that limit is reported explicitly below.
    let mut seen: BTreeSet<PathBuf> = BTreeSet::new();
    for dir in [
        "/usr/local/lib",
        "/opt/homebrew/lib",
        "/opt/local/lib",
        "/opt/veloce/lib",
    ] {
        collect_lib_dir(Path::new(dir), 0, &mut seen);
    }
    for path in seen {
        let name = path.file_name().unwrap_or_default().to_string_lossy();
        let product = lib_product(&name).unwrap_or("crypto library");
        let fp = file_sha256(&path).unwrap_or_default();
        push(
            findings,
            path.display().to_string(),
            format!("library: {} ({})", product, name),
            "crypto library provider",
            "context",
            "medium",
            if fp.is_empty() {
                "unreadable".to_string()
            } else {
                format!("sha256:{}", fp)
            },
            format!("shared crypto library installed at {}", path.display()),
        );
    }
    push(
        findings,
        "dyld shared cache".to_string(),
        "system dylibs reside in the dyld shared cache and are not \
         individually fingerprintable on disk"
            .to_string(),
        "coverage limitation",
        "context",
        "info",
        "/usr/lib (no on-disk dylib files on modern macOS)".to_string(),
        "blind spot reported explicitly (spec 4.5)".to_string(),
    );
}

#[cfg(target_os = "macos")]
fn collect_macos_configs(findings: &mut Vec<Finding>) {
    // LibreSSL/OpenSSL command-line tool version.
    if let Ok(out) = Command::new("openssl").arg("version").output() {
        let v = String::from_utf8_lossy(&out.stdout).trim().to_string();
        if !v.is_empty() {
            push(
                findings,
                "openssl (PATH)".to_string(),
                format!("tool: {}", v),
                "crypto library provider",
                "context",
                "info",
                "openssl version".to_string(),
                "OpenSSL or LibreSSL command-line tool present".to_string(),
            );
        }
    }
    // System PEM trust bundle shipped with macOS.
    if let Ok(text) = fs::read_to_string("/etc/ssl/cert.pem") {
        let count = text.matches("-----BEGIN CERTIFICATE-----").count();
        if count > 0 {
            push(
                findings,
                "/etc/ssl/cert.pem".to_string(),
                format!("OS certificate bundle: {} certificates", count),
                "authentication (trust anchors)",
                "context",
                "info",
                "/etc/ssl/cert.pem".to_string(),
                "system PEM trust bundle; individual certificates are \
                 predominantly RSA/ECDSA (quantum-vulnerable signatures); \
                 scan with `qsearch scan` for per-certificate fingerprints"
                    .to_string(),
            );
        }
    }
    if fs::metadata("/etc/ssl/openssl.cnf").is_ok() {
        push(
            findings,
            "/etc/ssl/openssl.cnf".to_string(),
            "crypto policy file (present)".to_string(),
            "endpoint configuration",
            "context",
            "info",
            "/etc/ssl/openssl.cnf".to_string(),
            "system-wide TLS/crypto configuration".to_string(),
        );
    }
}

#[cfg(target_os = "macos")]
fn collect_macos_keychain(findings: &mut Vec<Finding>) {
    let keychain = "/System/Library/Keychains/SystemRootCertificates.keychain";
    if let Ok(output) = Command::new("security")
        .args(["find-certificate", "-a", "-Z", keychain])
        .output()
    {
        if output.status.success() {
            let text = String::from_utf8_lossy(&output.stdout);
            let count = text
                .lines()
                .filter(|line| line.contains("SHA-256 hash"))
                .count();
            push(
                findings,
                keychain.to_string(),
                format!("macOS system roots: {} observed certificates", count),
                "authentication (trust anchors)",
                "context",
                "info",
                "security find-certificate -a -Z".to_string(),
                "macOS system trust store; export certificates for ".to_string()
                    + "per-certificate algorithm findings",
            );
        }
    }
}

#[cfg(target_os = "macos")]
pub fn collect(findings: &mut Vec<Finding>) {
    timed("libraries", findings, collect_macos_libraries);
    timed("keychain", findings, collect_macos_keychain);
    timed("configuration", findings, collect_macos_configs);
    timed("ssh", findings, collect_ssh);
    push(
        findings,
        "macOS process inventory".to_string(),
        "per-process loaded-library inventory is not available without \
         elevated tooling (no /proc on macOS)"
            .to_string(),
        "coverage limitation",
        "context",
        "info",
        "process memory maps".to_string(),
        "blind spot reported explicitly (spec 4.5)".to_string(),
    );
    push(
        findings,
        "macOS operating environment".to_string(),
        "application FIPS state requires live Veloce agent evidence".to_string(),
        "coverage limitation",
        "context",
        "info",
        "no macOS kernel FIPS-mode flag".to_string(),
        "Use the Veloce Desktop security dashboard for module hash, self-test, ".to_string()
            + "entropy, and approved-mode status",
    );
}

#[cfg(not(any(target_os = "linux", target_os = "windows", target_os = "macos")))]
pub fn collect(findings: &mut Vec<Finding>) {
    push(
        findings,
        std::env::consts::OS.to_string(),
        "host collector not implemented for this operating system".to_string(),
        "coverage limitation",
        "context",
        "info",
        "portable source scanner remains available".to_string(),
        "Use qsearch scan <path> for source and certificate discovery".to_string(),
    );
}
