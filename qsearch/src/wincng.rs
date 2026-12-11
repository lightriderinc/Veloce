// Registered cryptography on Windows (Phase 2): ask Windows itself what is
// installed, instead of guessing from files.
//
//   * CNG algorithms (BCryptEnumAlgorithms, bcrypt.dll), and a direct probe
//     of the post-quantum ones (BCryptOpenAlgorithmProvider "ML-KEM",
//     "ML-DSA", "SLH-DSA"): Windows 11 and Server 2025 have ML-KEM and
//     ML-DSA in CNG since the November 2025 update.
//   * Key storage providers (NCryptEnumStorageProviders, ncrypt.dll): the
//     software, TPM and smart-card providers, and any third-party HSM or
//     token driver registered with Windows.
//   * The TLS key-exchange groups Schannel will offer (Get-TlsEccCurve).
//     The ML-KEM hybrid groups (x25519_mlkem768, secp256r1_mlkem768,
//     secp384r1_mlkem1024) are supported since the July 2026 update but
//     are off until enabled.
//
// bcrypt.dll and ncrypt.dll are loaded at run time from System32 only, and
// every function is looked up by name, so the scanner still starts on a
// Windows version without them. Everything but that loading step is plain
// Rust that is compiled and tested on every platform.
#![cfg_attr(not(windows), allow(dead_code))]

use crate::Finding;
use std::ffi::c_void;

#[repr(C)]
pub struct AlgId {
    pub name: *const u16, // BCRYPT_ALGORITHM_IDENTIFIER.pszName
    pub class: u32,
    pub flags: u32,
}

#[repr(C)]
pub struct ProviderName {
    pub name: *const u16, // NCryptProviderName.pszName
    pub comment: *const u16,
}

pub type EnumAlgorithmsFn = unsafe extern "system" fn(u32, *mut u32, *mut *mut AlgId, u32) -> i32;
pub type FreeBufferFn = unsafe extern "system" fn(*mut c_void);
pub type OpenAlgorithmFn = unsafe extern "system" fn(*mut *mut c_void, *const u16, *const u16, u32) -> i32;
pub type CloseAlgorithmFn = unsafe extern "system" fn(*mut c_void, u32) -> i32;
pub type EnumStorageProvidersFn = unsafe extern "system" fn(*mut u32, *mut *mut ProviderName, u32) -> i32;
pub type NcryptFreeBufferFn = unsafe extern "system" fn(*mut c_void) -> i32;

#[derive(Default)]
pub struct Api {
    pub enum_algorithms: Option<EnumAlgorithmsFn>,
    pub free_buffer: Option<FreeBufferFn>,
    pub open_algorithm: Option<OpenAlgorithmFn>,
    pub close_algorithm: Option<CloseAlgorithmFn>,
    pub enum_storage_providers: Option<EnumStorageProvidersFn>,
    pub ncrypt_free_buffer: Option<NcryptFreeBufferFn>,
}

// BCRYPT_*_OPERATION flags: cipher, hash, asymmetric encryption, secret
// agreement, signature, RNG, key derivation, and the newer bits (key
// encapsulation). An unknown bit just returns an error and is skipped.
const OPERATIONS: &[u32] = &[0x1, 0x2, 0x4, 0x8, 0x10, 0x20, 0x40, 0x80, 0x100];
const PQC_PROBES: &[&str] = &["ML-KEM", "ML-DSA", "SLH-DSA"];
const MAX_WIDE: usize = 4096;

pub fn to_wide(s: &str) -> Vec<u16> {
    s.encode_utf16().chain(std::iter::once(0)).collect()
}

// A NUL-terminated UTF-16 string from Windows; at most MAX_WIDE units.
unsafe fn from_wide(p: *const u16) -> String {
    if p.is_null() {
        return String::new();
    }
    let mut len = 0;
    while len < MAX_WIDE && *p.add(len) != 0 {
        len += 1;
    }
    String::from_utf16_lossy(std::slice::from_raw_parts(p, len))
}

// Names of the algorithms registered with CNG, in a stable order.
pub fn registered_algorithms(api: &Api) -> Vec<String> {
    let mut names: Vec<String> = Vec::new();
    if let (Some(enumerate), Some(free)) = (api.enum_algorithms, api.free_buffer) {
        for &op in OPERATIONS {
            let mut count: u32 = 0;
            let mut list: *mut AlgId = std::ptr::null_mut();
            let status = unsafe { enumerate(op, &mut count, &mut list, 0) };
            if status != 0 || list.is_null() {
                continue;
            }
            for i in 0..count.min(1024) as usize {
                let name = unsafe { from_wide((*list.add(i)).name) };
                if !name.is_empty() && !names.contains(&name) {
                    names.push(name);
                }
            }
            unsafe { free(list as *mut c_void) };
        }
    }
    if let (Some(open), Some(close)) = (api.open_algorithm, api.close_algorithm) {
        for probe in PQC_PROBES {
            if names.iter().any(|n| n.eq_ignore_ascii_case(probe)) {
                continue;
            }
            let wide = to_wide(probe);
            let mut handle: *mut c_void = std::ptr::null_mut();
            if unsafe { open(&mut handle, wide.as_ptr(), std::ptr::null(), 0) } == 0 && !handle.is_null() {
                unsafe { close(handle, 0) };
                names.push(probe.to_string());
            }
        }
    }
    names.sort_by_key(|n| n.to_uppercase());
    names
}

// (name, description) of every key storage provider.
pub fn storage_providers(api: &Api) -> Vec<(String, String)> {
    let mut out = Vec::new();
    if let (Some(enumerate), Some(free)) = (api.enum_storage_providers, api.ncrypt_free_buffer) {
        let mut count: u32 = 0;
        let mut list: *mut ProviderName = std::ptr::null_mut();
        if unsafe { enumerate(&mut count, &mut list, 0) } == 0 && !list.is_null() {
            for i in 0..count.min(256) as usize {
                let entry = unsafe { &*list.add(i) };
                let (name, comment) = unsafe { (from_wide(entry.name), from_wide(entry.comment)) };
                if !name.is_empty() {
                    out.push((name, comment));
                }
            }
            unsafe { free(list as *mut c_void) };
        }
    }
    out
}

// (classification, risk, service) of a CNG algorithm name worth reporting.
// Symmetric ciphers, modern hashes, MACs and RNGs are only counted.
pub fn classify(name: &str) -> Option<(&'static str, &'static str, &'static str)> {
    let n = name.to_uppercase();
    let pqc = ["ML-KEM", "ML-DSA", "SLH-DSA", "LMS", "XMSS"];
    if pqc.iter().any(|p| n == *p || n.starts_with(&format!("{}-", p)) || n.starts_with(&format!("{}_", p))) {
        let service = if n.starts_with("ML-KEM") { "key establishment" } else { "digital signature" };
        return Some(("pqc-ready", "info", service));
    }
    match n.as_str() {
        "RSA" => Some(("quantum-vulnerable", "high", "key establishment / digital signature")),
        "RSA_SIGN" | "DSA" => Some(("quantum-vulnerable", "high", "digital signature")),
        "DH" => Some(("quantum-vulnerable", "high", "key establishment")),
        "MD2" | "MD4" | "MD5" => Some(("quantum-vulnerable", "medium", "digest")),
        "RC2" | "RC4" | "DES" | "DESX" | "3DES" | "3DES_112" => Some(("quantum-vulnerable", "medium", "encrypted connection")),
        _ if n.starts_with("ECDH") => Some(("quantum-vulnerable", "high", "key establishment")),
        _ if n.starts_with("ECDSA") => Some(("quantum-vulnerable", "high", "digital signature")),
        _ => None,
    }
}

fn finding(asset: &str, algorithm: String, service: &str, class: &str, risk: &str, evidence: String, detail: String) -> Finding {
    Finding {
        asset: asset.to_string(),
        algorithm,
        service: service.to_string(),
        classification: class.to_string(),
        risk: risk.to_string(),
        evidence,
        detail,
        provenance: "directly observed".to_string(),
        confidence: "high".to_string(),
        last_observed: crate::now(),
        collector: "host".to_string(),
        ..Default::default()
    }
}

const CNG_ASSET: &str = "Windows CNG (bcrypt.dll)";
// "OS crypto API" is not a confidentiality service, so registered
// quantum-vulnerable algorithms are P2: available, not proof of use.
const CNG_SERVICE: &str = "OS crypto API (Windows CNG)";

pub fn algorithm_findings(names: &[String]) -> Vec<Finding> {
    let mut out = Vec::new();
    let mut pqc: Vec<&str> = Vec::new();
    for name in names {
        if let Some((class, risk, _)) = classify(name) {
            if class == "pqc-ready" {
                pqc.push(name);
            }
            out.push(finding(
                CNG_ASSET,
                format!("Windows CNG algorithm: {}", name),
                CNG_SERVICE,
                class,
                risk,
                format!("BCryptEnumAlgorithms name={}", name),
                "algorithm registered with Windows CNG (available to every application)".to_string(),
            ));
        }
    }
    let summary = if pqc.is_empty() {
        "no post-quantum algorithms (Windows 11 and Server 2025 add ML-KEM and ML-DSA with the \
         November 2025 update)"
            .to_string()
    } else {
        format!("post-quantum: {}", pqc.join(", "))
    };
    out.push(finding(
        CNG_ASSET,
        format!("Windows CNG: {} registered algorithms; {}", names.len(), summary),
        CNG_SERVICE,
        "context",
        "info",
        "BCryptEnumAlgorithms".to_string(),
        format!("all registered: {}", names.join(", ")),
    ));
    out
}

pub fn provider_findings(providers: &[(String, String)]) -> Vec<Finding> {
    providers
        .iter()
        .map(|(name, comment)| {
            finding(
                "Windows key storage providers (ncrypt.dll)",
                format!("key storage provider: {}", name),
                "crypto library provider",
                "context",
                "info",
                "NCryptEnumStorageProviders".to_string(),
                if comment.is_empty() { "registered with Windows CNG".to_string() } else { comment.clone() },
            )
        })
        .collect()
}

// Group names, one per line, as Get-TlsEccCurve prints them.
pub fn parse_tls_groups(text: &str) -> Vec<String> {
    text.lines()
        .map(|l| l.trim())
        .filter(|l| !l.is_empty() && !l.starts_with('-') && !l.eq_ignore_ascii_case("name"))
        .map(|l| l.to_string())
        .collect()
}

const TLS_ASSET: &str = "Windows TLS (Schannel) key-exchange groups";

pub fn tls_findings(groups: &[String], cng_has_mlkem: bool) -> Vec<Finding> {
    let pq: Vec<&String> = groups.iter().filter(|g| g.to_lowercase().contains("mlkem")).collect();
    let listed = groups.join(", ");
    if !pq.is_empty() {
        let first = groups.first().map(|g| g.to_lowercase().contains("mlkem")).unwrap_or(false);
        return vec![finding(
            TLS_ASSET,
            "TLS (Windows Schannel): ML-KEM hybrid key exchange enabled".to_string(),
            "key establishment (TLS 1.3 hybrid)",
            "pqc-ready",
            "info",
            "Get-TlsEccCurve".to_string(),
            format!(
                "enabled groups in order: {}{}",
                listed,
                if first { "" } else { "; a classical group is preferred first" }
            ),
        )];
    }
    let how = if cng_has_mlkem {
        "this Windows has ML-KEM; enable x25519_mlkem768 (Group Policy: Network > SSL Configuration \
         Settings > ECC Curve Order, or Enable-TlsEccCurve)"
    } else {
        "the ML-KEM hybrid groups need Windows 11 24H2/25H2 or Server 2025 with the July 2026 update, \
         then enabling (Group Policy ECC Curve Order, or Enable-TlsEccCurve)"
    };
    vec![finding(
        TLS_ASSET,
        "TLS (Windows Schannel): classical key exchange only".to_string(),
        "key establishment",
        "quantum-vulnerable",
        "high",
        "Get-TlsEccCurve".to_string(),
        format!("enabled groups: {}; {}", if listed.is_empty() { "Windows defaults" } else { &listed }, how),
    )]
}

pub fn blind_spot(asset: &str, what: &str) -> Finding {
    finding(
        asset,
        what.to_string(),
        "coverage limitation",
        "context",
        "info",
        asset.to_string(),
        "could not be read on this computer".to_string(),
    )
}

#[cfg(windows)]
mod sys {
    use super::*;

    #[link(name = "kernel32")]
    extern "system" {
        fn LoadLibraryExW(name: *const u16, file: *mut c_void, flags: u32) -> *mut c_void;
        fn GetProcAddress(module: *mut c_void, name: *const u8) -> *mut c_void;
    }
    const LOAD_LIBRARY_SEARCH_SYSTEM32: u32 = 0x0000_0800;

    fn module(dll: &str) -> *mut c_void {
        let name = to_wide(dll);
        unsafe { LoadLibraryExW(name.as_ptr(), std::ptr::null_mut(), LOAD_LIBRARY_SEARCH_SYSTEM32) }
    }

    fn symbol(module: *mut c_void, name: &str) -> Option<*mut c_void> {
        if module.is_null() {
            return None;
        }
        let mut c = name.as_bytes().to_vec();
        c.push(0);
        let p = unsafe { GetProcAddress(module, c.as_ptr()) };
        if p.is_null() { None } else { Some(p) }
    }

    pub fn load() -> Api {
        let bcrypt = module("bcrypt.dll");
        let ncrypt = module("ncrypt.dll");
        unsafe {
            Api {
                enum_algorithms: symbol(bcrypt, "BCryptEnumAlgorithms").map(|p| std::mem::transmute::<*mut c_void, EnumAlgorithmsFn>(p)),
                free_buffer: symbol(bcrypt, "BCryptFreeBuffer").map(|p| std::mem::transmute::<*mut c_void, FreeBufferFn>(p)),
                open_algorithm: symbol(bcrypt, "BCryptOpenAlgorithmProvider").map(|p| std::mem::transmute::<*mut c_void, OpenAlgorithmFn>(p)),
                close_algorithm: symbol(bcrypt, "BCryptCloseAlgorithmProvider").map(|p| std::mem::transmute::<*mut c_void, CloseAlgorithmFn>(p)),
                enum_storage_providers: symbol(ncrypt, "NCryptEnumStorageProviders").map(|p| std::mem::transmute::<*mut c_void, EnumStorageProvidersFn>(p)),
                ncrypt_free_buffer: symbol(ncrypt, "NCryptFreeBuffer").map(|p| std::mem::transmute::<*mut c_void, NcryptFreeBufferFn>(p)),
            }
        }
    }
}

#[cfg(windows)]
pub fn collect(findings: &mut Vec<Finding>) {
    let api = sys::load();
    let names = registered_algorithms(&api);
    if names.is_empty() {
        findings.push(blind_spot(CNG_ASSET, "Windows CNG algorithm list unavailable"));
    } else {
        findings.extend(algorithm_findings(&names));
    }
    findings.extend(provider_findings(&storage_providers(&api)));
    let cng_has_mlkem = names.iter().any(|n| n.eq_ignore_ascii_case("ML-KEM"));
    let output = std::process::Command::new("powershell.exe")
        .args(["-NoProfile", "-NonInteractive", "-Command", "Get-TlsEccCurve"])
        .output();
    match output {
        Ok(o) if o.status.success() => {
            let groups = parse_tls_groups(&String::from_utf8_lossy(&o.stdout));
            findings.extend(tls_findings(&groups, cng_has_mlkem));
        }
        _ => findings.push(blind_spot(TLS_ASSET, "Windows TLS group list unavailable (Get-TlsEccCurve)")),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::Mutex;

    fn leak_wide(s: &str) -> *const u16 {
        Box::leak(to_wide(s).into_boxed_slice()).as_ptr()
    }

    static OPENED: Mutex<Vec<String>> = Mutex::new(Vec::new());

    unsafe extern "system" fn fake_enum(op: u32, count: *mut u32, list: *mut *mut AlgId, _flags: u32) -> i32 {
        let names: &[&str] = match op {
            0x1 => &["AES", "3DES", "RC4"],
            0x2 => &["SHA256", "MD5"],
            0x4 => &["RSA"],
            0x8 => &["DH", "ECDH_P256", "ECDH"],
            0x10 => &["RSA_SIGN", "ECDSA_P384", "ML-DSA"],
            _ => return -1073741811, // STATUS_INVALID_PARAMETER
        };
        let items: Vec<AlgId> = names.iter().map(|n| AlgId { name: leak_wide(n), class: 0, flags: 0 }).collect();
        *count = items.len() as u32;
        *list = Box::leak(items.into_boxed_slice()).as_mut_ptr();
        0
    }
    unsafe extern "system" fn fake_free(_p: *mut c_void) {}
    unsafe extern "system" fn fake_open(handle: *mut *mut c_void, name: *const u16, _i: *const u16, _f: u32) -> i32 {
        let name = from_wide(name);
        OPENED.lock().unwrap().push(name.clone());
        if name == "ML-KEM" {
            *handle = 8 as *mut c_void;
            0
        } else {
            -1073741275 // STATUS_NOT_FOUND
        }
    }
    unsafe extern "system" fn fake_close(_h: *mut c_void, _f: u32) -> i32 { 0 }
    unsafe extern "system" fn fake_providers(count: *mut u32, list: *mut *mut ProviderName, _f: u32) -> i32 {
        let items = vec![
            ProviderName { name: leak_wide("Microsoft Software Key Storage Provider"), comment: leak_wide("") },
            ProviderName { name: leak_wide("Microsoft Platform Crypto Provider"), comment: leak_wide("TPM") },
        ];
        *count = 2;
        *list = Box::leak(items.into_boxed_slice()).as_mut_ptr();
        0
    }
    unsafe extern "system" fn fake_nfree(_p: *mut c_void) -> i32 { 0 }

    fn fake_api() -> Api {
        Api {
            enum_algorithms: Some(fake_enum),
            free_buffer: Some(fake_free),
            open_algorithm: Some(fake_open),
            close_algorithm: Some(fake_close),
            enum_storage_providers: Some(fake_providers),
            ncrypt_free_buffer: Some(fake_nfree),
        }
    }

    #[test]
    fn enumerates_and_probes_post_quantum_algorithms() {
        let names = registered_algorithms(&fake_api());
        assert!(names.contains(&"ML-KEM".to_string()), "probed: {:?}", names);
        assert!(names.contains(&"ML-DSA".to_string()) && names.contains(&"ECDH_P256".to_string()));
        // ML-DSA was enumerated, so only ML-KEM and SLH-DSA are probed.
        assert_eq!(*OPENED.lock().unwrap(), ["ML-KEM", "SLH-DSA"]);
        let found = algorithm_findings(&names);
        let get = |a: &str| found.iter().find(|f| f.algorithm == format!("Windows CNG algorithm: {}", a));
        assert_eq!(get("RSA").unwrap().classification, "quantum-vulnerable");
        assert_eq!(get("ML-KEM").unwrap().classification, "pqc-ready");
        assert_eq!(get("RC4").unwrap().risk, "medium");
        assert!(get("AES").is_none() && get("SHA256").is_none());
        let summary = found.last().unwrap();
        assert!(summary.algorithm.contains("post-quantum: ML-DSA, ML-KEM"), "{}", summary.algorithm);
        assert!(registered_algorithms(&Api::default()).is_empty());
    }

    #[test]
    fn providers() {
        let p = provider_findings(&storage_providers(&fake_api()));
        assert_eq!(p.len(), 2);
        assert_eq!(p[1].algorithm, "key storage provider: Microsoft Platform Crypto Provider");
        assert_eq!(p[1].detail, "TPM");
    }

    #[test]
    fn tls_groups() {
        let defaults = parse_tls_groups("\r\ncurve25519\r\nNistP256\r\nNistP384\r\n");
        assert_eq!(defaults, ["curve25519", "NistP256", "NistP384"]);
        let f = &tls_findings(&defaults, true)[0];
        assert_eq!((f.classification.as_str(), f.risk.as_str()), ("quantum-vulnerable", "high"));
        assert!(f.detail.contains("this Windows has ML-KEM") && f.algorithm.starts_with("TLS"));
        let enabled = parse_tls_groups("x25519_mlkem768\nSecP256r1_MLKEM768\ncurve25519\n");
        let f = &tls_findings(&enabled, true)[0];
        assert_eq!(f.classification, "pqc-ready");
        assert!(!f.detail.contains("preferred first"));
        let later = parse_tls_groups("curve25519\nx25519_mlkem768\n");
        assert!(tls_findings(&later, true)[0].detail.contains("a classical group is preferred first"));
    }
}
