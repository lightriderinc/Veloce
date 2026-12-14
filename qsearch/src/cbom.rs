// CycloneDX 1.6 CBOM writer (spec 4.8). The file validates against the
// official bom-1.6 JSON schema and follows the shape other CBOM tools read:
// a serial number, a bom-ref on every component, a primitive on every
// algorithm, structured evidence (location and line), and a dependency
// graph. Lightrider fields ride in `properties`; coverage limitations are
// BOM metadata, not components.
//
// Every evaluated asset of evaluation.json has exactly one component, marked
// with the property `veloce:label`. Certificates add one component each, with
// their public key and the algorithms they reference.
use crate::evaluation::{Asset, Evaluation};
use crate::hostinfo::HostInfo;
use crate::jobj;
use crate::json::J;
use crate::workbook::iso_date;
use crate::Finding;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::hash::{BuildHasher, Hasher};
use std::path::Path;

const MAX_OCCURRENCES: usize = 64;

// ------------------------------------------------------------- algorithms

// What the CBOM states about one algorithm.
#[derive(Clone)]
pub struct Alg {
    pub name: String,
    pub primitive: &'static str,
    pub parameter_set: String,
    pub curve: String,
    pub functions: &'static [&'static str],
    pub classical: Option<u32>, // classical security level, bits
    pub quantum: Option<u32>,   // NIST quantum security category, 0 to 6
    pub oid: String,
}

fn alg(name: &str, primitive: &'static str) -> Alg {
    Alg {
        name: name.to_string(),
        primitive,
        parameter_set: String::new(),
        curve: String::new(),
        functions: &[],
        classical: None,
        quantum: None,
        oid: String::new(),
    }
}

// Classical strength of an integer-factorization or finite-field key
// (NIST SP 800-57 Part 1, Table 2).
fn ifc_strength(bits: u32) -> Option<u32> {
    match bits {
        0 => None,
        b if b >= 15360 => Some(256),
        b if b >= 7680 => Some(192),
        b if b >= 3072 => Some(128),
        b if b >= 2048 => Some(112),
        b if b >= 1024 => Some(80),
        _ => Some(0),
    }
}

fn with_bits(mut a: Alg, family: &str, bits: u32) -> Alg {
    if bits > 0 {
        a.name = format!("{}-{}", family, bits);
        a.parameter_set = bits.to_string();
    }
    a.classical = ifc_strength(bits);
    a.quantum = Some(0);
    a
}

fn rsa(bits: u32) -> Alg {
    let mut a = with_bits(alg("RSA", "pke"), "RSA", bits);
    a.functions = &["keygen", "encrypt", "decrypt", "sign", "verify"];
    a.oid = "1.2.840.113549.1.1.1".to_string();
    a
}

// SEC 2 curve name for the spellings qSearch meets.
fn curve_name(text: &str) -> &'static str {
    let t = text.to_lowercase();
    if t.contains("256k1") {
        "secp256k1"
    } else if t.contains("p-256") || t.contains("p256") || t.contains("secp256r1") || t.contains("prime256v1") {
        "secp256r1"
    } else if t.contains("p-384") || t.contains("p384") || t.contains("secp384r1") {
        "secp384r1"
    } else if t.contains("p-521") || t.contains("p521") || t.contains("secp521r1") {
        "secp521r1"
    } else {
        ""
    }
}

fn curve_bits(curve: &str) -> u32 {
    match curve {
        "secp256r1" | "secp256k1" => 256,
        "secp384r1" => 384,
        "secp521r1" => 521,
        _ => 0,
    }
}

// An elliptic-curve algorithm: `family` is EC, ECDSA or ECDH.
fn ec(family: &str, primitive: &'static str, curve: &str) -> Alg {
    let mut a = alg(family, primitive);
    if !curve.is_empty() {
        a.name = format!("{}-{}", family, curve);
        a.curve = curve.to_string();
        let bits = curve_bits(curve);
        if bits > 0 {
            a.classical = Some(bits / 2);
        }
    }
    a.quantum = Some(0);
    match primitive {
        "signature" => a.functions = &["sign", "verify"],
        "key-agree" => a.functions = &["keygen"],
        _ => {}
    }
    a
}

fn pqc(family: &str, primitive: &'static str, set: &str) -> Alg {
    let mut a = alg(family, primitive);
    a.functions = if primitive == "kem" {
        &["keygen", "encapsulate", "decapsulate"]
    } else {
        &["keygen", "sign", "verify"]
    };
    let (quantum, oid) = match (family, set) {
        ("ML-KEM", "512") => (Some(1), "2.16.840.1.101.3.4.4.1"),
        ("ML-KEM", "768") => (Some(3), "2.16.840.1.101.3.4.4.2"),
        ("ML-KEM", "1024") => (Some(5), "2.16.840.1.101.3.4.4.3"),
        ("ML-DSA", "44") => (Some(2), "2.16.840.1.101.3.4.3.17"),
        ("ML-DSA", "65") => (Some(3), "2.16.840.1.101.3.4.3.18"),
        ("ML-DSA", "87") => (Some(5), "2.16.840.1.101.3.4.3.19"),
        _ => (None, ""),
    };
    if quantum.is_some() {
        a.name = format!("{}-{}", family, set);
        a.parameter_set = set.to_string();
    }
    a.quantum = quantum;
    a.oid = oid.to_string();
    a
}

fn hash_suffix(text: &str) -> &'static str {
    let t = text.to_lowercase();
    for (needle, name) in [
        ("sha512", "SHA-512"),
        ("sha384", "SHA-384"),
        ("sha256", "SHA-256"),
        ("sha224", "SHA-224"),
        ("sha1", "SHA-1"),
        ("md5", "MD5"),
    ] {
        if t.contains(needle) {
            return name;
        }
    }
    ""
}

// CycloneDX description of a qSearch algorithm label. `bits` is the observed
// key length (0 when not observed); `hint` is text that may name a curve.
pub fn describe(label: &str, bits: u32, hint: &str) -> Alg {
    // Windows CNG names (BCryptEnumAlgorithms): RSA, RSA_SIGN, DH, DSA,
    // ECDH_P256, ECDSA_P384, 3DES_112, ML-KEM ...
    if let Some(cng) = label.strip_prefix("Windows CNG algorithm: ") {
        let u = cng.trim().to_uppercase();
        if u == "RSA" || u == "RSA_SIGN" {
            return rsa(bits);
        }
        if u.starts_with("ECDH") {
            return ec("ECDH", "key-agree", curve_name(&u));
        }
        if u.starts_with("ECDSA") {
            return ec("ECDSA", "signature", curve_name(&u));
        }
        if u.starts_with("3DES") {
            return describe("3DES", 0, "");
        }
        if u == "DES" || u == "DESX" {
            return describe("kernel algorithm: des", 0, "");
        }
        if u == "MD4" {
            return describe("kernel algorithm: md4", 0, "");
        }
        if u == "MD2" {
            let mut a = alg("MD2", "hash");
            a.functions = &["digest"];
            a.quantum = Some(0);
            a.oid = "1.2.840.113549.2.2".to_string();
            return a;
        }
        if u == "RC2" {
            let mut a = alg("RC2", "block-cipher");
            a.functions = &["encrypt", "decrypt"];
            a.quantum = Some(0);
            a.oid = "1.2.840.113549.3.2".to_string();
            return a;
        }
        return describe(&u, bits, hint);
    }
    let kernel = label.strip_prefix("kernel algorithm: ");
    let key = kernel
        .or_else(|| label.strip_prefix("SSH host key: "))
        .unwrap_or(label);
    let lower = key.to_lowercase();

    if let Some(k) = kernel {
        // Linux kernel crypto API names.
        let k = k.to_lowercase();
        if k.starts_with("pkcs1") {
            let hash = hash_suffix(&k);
            let mut a = if hash.is_empty() {
                alg("RSA-PKCS1-1.5", "pke")
            } else {
                let mut s = alg(&format!("RSA-PKCS1-1.5-{}", hash), "signature");
                s.functions = &["sign", "verify"];
                s
            };
            a.quantum = Some(0);
            return a;
        }
        if k.starts_with("ecdsa") {
            return ec("ECDSA", "signature", curve_name(&k));
        }
        if k.starts_with("ecdh") {
            return ec("ECDH", "key-agree", curve_name(&k));
        }
        if k.starts_with("des3") {
            return describe("3DES", 0, "");
        }
        if k.starts_with("des") {
            let mut a = alg("DES", "block-cipher");
            a.classical = Some(56);
            a.quantum = Some(0);
            return a;
        }
        if k == "arc4" {
            return describe("RC4", 0, "");
        }
        if k.starts_with("md4") {
            let mut a = alg("MD4", "hash");
            a.functions = &["digest"];
            a.quantum = Some(0);
            return a;
        }
        if k.starts_with("md5") {
            return describe("MD5", 0, "");
        }
        if k.starts_with("curve25519") {
            return describe("X25519", 0, "");
        }
        if k == "dh" || k.contains("ffdhe") {
            return describe("DH", 0, "");
        }
    }

    match lower.as_str() {
        "rsa" => rsa(bits),
        "rsa-2048" => rsa(2048),
        "rsa-4096" => rsa(4096),
        "ecdsa" => ec("ECDSA", "signature", curve_name(hint)),
        "ecdh" => ec("ECDH", "key-agree", curve_name(hint)),
        "ec (ecdsa/ecdh)" | "ec" => ec("EC", "pke", curve_name(hint)),
        "x25519" | "x448" => {
            let mut a = alg(if lower == "x448" { "X448" } else { "X25519" }, "key-agree");
            a.curve = if lower == "x448" { "Curve448" } else { "Curve25519" }.to_string();
            a.functions = &["keygen"];
            a.classical = Some(if lower == "x448" { 224 } else { 128 });
            a.quantum = Some(0);
            a.oid = if lower == "x448" { "1.3.101.111" } else { "1.3.101.110" }.to_string();
            a
        }
        "ed25519" | "ed448" => {
            let mut a = alg(if lower == "ed448" { "Ed448" } else { "Ed25519" }, "signature");
            a.curve = if lower == "ed448" { "Ed448" } else { "Ed25519" }.to_string();
            a.functions = &["keygen", "sign", "verify"];
            a.classical = Some(if lower == "ed448" { 224 } else { 128 });
            a.quantum = Some(0);
            a.oid = if lower == "ed448" { "1.3.101.113" } else { "1.3.101.112" }.to_string();
            a
        }
        // DH-2048 etc.: the group size from the network discovery (SSH groups).
        _ if lower.starts_with("dh-") && lower[3..].parse::<u32>().is_ok() => {
            let size = lower[3..].parse::<u32>().unwrap_or(0);
            let mut a = with_bits(alg("DH", "key-agree"), "DH", size);
            a.functions = &["keygen"];
            a
        }
        "dh" => {
            let mut a = with_bits(alg("DH", "key-agree"), "DH", bits);
            a.functions = &["keygen"];
            a
        }
        "dsa" => {
            let mut a = with_bits(alg("DSA", "signature"), "DSA", bits);
            a.functions = &["sign", "verify"];
            a.oid = "1.2.840.10040.4.1".to_string();
            a
        }
        "3des" => {
            let mut a = alg("3DES", "block-cipher");
            a.functions = &["encrypt", "decrypt"];
            a.classical = Some(112);
            a.quantum = Some(0);
            a
        }
        "rc4" => {
            let mut a = alg("RC4", "stream-cipher");
            a.functions = &["encrypt", "decrypt"];
            a.quantum = Some(0);
            a
        }
        "md5" => {
            let mut a = alg("MD5", "hash");
            a.functions = &["digest"];
            a.quantum = Some(0);
            a.oid = "1.2.840.113549.2.5".to_string();
            a
        }
        "ml-kem" => pqc("ML-KEM", "kem", ""),
        "ml-kem (kyber)" => {
            let mut a = pqc("ML-KEM", "kem", "");
            a.name = "Kyber".to_string();
            a
        }
        "ml-dsa" => pqc("ML-DSA", "signature", ""),
        "ml-dsa (dilithium)" => {
            let mut a = pqc("ML-DSA", "signature", "");
            a.name = "Dilithium".to_string();
            a
        }
        "slh-dsa" => {
            let mut a = alg("SLH-DSA", "signature");
            a.functions = &["keygen", "sign", "verify"];
            a
        }
        "x25519mlkem768 hybrid" => {
            let mut a = alg("X25519MLKEM768", "kem");
            a.parameter_set = "768".to_string();
            a.functions = &["keygen", "encapsulate", "decapsulate"];
            a.quantum = Some(3);
            a
        }
        // Seen by the desktop's external TLS check (the CNSA 2.0 group and
        // its P-256 sibling); key exchange like X25519MLKEM768.
        "secp384r1mlkem1024 hybrid" => {
            let mut a = alg("SecP384r1MLKEM1024", "kem");
            a.parameter_set = "1024".to_string();
            a.functions = &["keygen", "encapsulate", "decapsulate"];
            a.quantum = Some(5);
            a
        }
        "secp256r1mlkem768 hybrid" => {
            let mut a = alg("SecP256r1MLKEM768", "kem");
            a.parameter_set = "768".to_string();
            a.functions = &["keygen", "encapsulate", "decapsulate"];
            a.quantum = Some(3);
            a
        }
        // OpenSSH's NTRU Prime hybrid (sntrup761x25519-sha512), seen by the
        // network discovery. Post-quantum but not NIST-standardized, so no
        // NIST security level is claimed.
        "sntrup761x25519 hybrid" => {
            let mut a = alg("sntrup761x25519", "kem");
            a.parameter_set = "761".to_string();
            a.functions = &["keygen", "encapsulate", "decapsulate"];
            a
        }
        _ if named(key, bits).is_some() => named(key, bits).unwrap(),
        _ => {
            for (prefix, primitive) in [("ML-KEM", "kem"), ("ML-DSA", "signature")] {
                if let Some(set) = key.strip_prefix(prefix).and_then(|r| r.strip_prefix('-')) {
                    return pqc(prefix, primitive, set);
                }
            }
            if lower.starts_with("ecdsa/ecdh") {
                // A named curve without the operation: the key family.
                return ec("EC", "pke", curve_name(&lower));
            }
            let mut a = alg(key, "unknown");
            if lower.contains("rsa") || lower.contains("ec") {
                a.quantum = Some(0);
            }
            a
        }
    }
}

// The names qSearch 1.6.0 adds: key sizes in the label ("RSA-3072",
// "DSA-2048"), JWT algorithms, and quantum-safe cryptography (AES, SHA-2,
// SHA-3, HMAC, key derivation), which is listed but never counted as risk.
// Security levels: classical bits, and the NIST post-quantum category
// (AES-128 = 1, SHA-256 collisions = 2, AES-192 = 3, SHA-384 = 4,
// AES-256 = 5); none where the strength depends on a key or setting.
fn named(label: &str, bits: u32) -> Option<Alg> {
    let lower = label.to_lowercase();
    let size = |prefix: &str| lower.strip_prefix(prefix).and_then(|r| r.parse::<u32>().ok());
    if let Some(n) = size("rsa-") {
        return Some(rsa(n));
    }
    if let Some(n) = size("dsa-") {
        let mut a = with_bits(alg("DSA", "signature"), "DSA", n);
        a.functions = &["sign", "verify"];
        a.oid = "1.2.840.10040.4.1".to_string();
        return Some(a);
    }
    // JWT: RS = RSASSA-PKCS1-v1_5, PS = RSASSA-PSS, ES = ECDSA, each with SHA-2.
    if let Some(jwt) = lower.split("(jwt ").nth(1).map(|r| r.trim_end_matches(')')) {
        let hash = match &jwt[jwt.len().saturating_sub(3)..] {
            "256" => "SHA-256",
            "384" => "SHA-384",
            "512" => "SHA-512",
            _ => "",
        };
        if jwt.starts_with("es") {
            let mut a = ec("ECDSA", "signature", curve_name(&lower));
            if !hash.is_empty() {
                a.name = format!("{}-{}", a.name, hash);
            }
            return Some(a);
        }
        let family = if jwt.starts_with("ps") { "RSASSA-PSS" } else { "RSASSA-PKCS1-1.5" };
        let mut a = with_bits(alg(family, "signature"), family, bits);
        if !hash.is_empty() {
            a.name = format!("{}-{}", a.name, hash);
        }
        a.functions = &["sign", "verify"];
        return Some(a);
    }
    let symmetric = |name: &str, primitive: &'static str, key: Option<u32>, quantum: Option<u32>| {
        let mut a = alg(name, primitive);
        a.functions = &["encrypt", "decrypt"];
        a.classical = key;
        a.quantum = quantum;
        if let Some(k) = key {
            if name.starts_with("AES") {
                a.parameter_set = k.to_string();
            }
        }
        a
    };
    let digest = |name: &str, primitive: &'static str, classical: Option<u32>, quantum: Option<u32>| {
        let mut a = alg(name, primitive);
        a.functions = &["digest"];
        a.classical = classical;
        a.quantum = quantum;
        a
    };
    let a = match lower.as_str() {
        "aes" => symmetric("AES", "block-cipher", None, None),
        "aes-128" => symmetric("AES-128", "block-cipher", Some(128), Some(1)),
        "aes-192" => symmetric("AES-192", "block-cipher", Some(192), Some(3)),
        "aes-256" => symmetric("AES-256", "block-cipher", Some(256), Some(5)),
        "chacha20" => symmetric("ChaCha20", "stream-cipher", Some(256), Some(5)),
        "des" => symmetric("DES", "block-cipher", Some(56), Some(0)),
        "rc2" => symmetric("RC2", "block-cipher", None, Some(0)),
        "sha-1" => {
            let mut a = digest("SHA-1", "hash", Some(63), Some(0));
            a.oid = "1.3.14.3.2.26".to_string();
            a
        }
        "sha-224" => digest("SHA-224", "hash", Some(112), Some(1)),
        "sha-256" => digest("SHA-256", "hash", Some(128), Some(2)),
        "sha-384" => digest("SHA-384", "hash", Some(192), Some(4)),
        "sha-512" => digest("SHA-512", "hash", Some(256), Some(5)),
        "sha3-256" => digest("SHA3-256", "hash", Some(128), Some(2)),
        "sha3-384" => digest("SHA3-384", "hash", Some(192), Some(4)),
        "sha3-512" => digest("SHA3-512", "hash", Some(256), Some(5)),
        "shake128" => digest("SHAKE128", "xof", Some(128), Some(2)),
        "shake256" => digest("SHAKE256", "xof", Some(256), Some(5)),
        "blake2s" => digest("BLAKE2s", "hash", Some(128), Some(2)),
        "blake2b" => digest("BLAKE2b", "hash", Some(256), Some(5)),
        "blake3" => digest("BLAKE3", "hash", Some(128), Some(2)),
        "hmac" | "hmac-sha256" | "hmac-sha384" | "hmac-sha512" => {
            let name = if lower == "hmac" { "HMAC".to_string() } else { format!("HMAC-SHA-{}", &lower[8..]) };
            let mut a = alg(&name, "mac");
            a.functions = &["tag", "verify"];
            a
        }
        "hkdf" | "pbkdf2" | "argon2" | "bcrypt" | "scrypt" => {
            let name = match lower.as_str() {
                "hkdf" => "HKDF",
                "pbkdf2" => "PBKDF2",
                "argon2" => "Argon2",
                "bcrypt" => "bcrypt",
                _ => "scrypt",
            };
            let mut a = alg(name, "kdf");
            a.functions = &["keyderive"];
            a
        }
        "rsa/ec (library keygen)" => {
            let mut a = alg("RSA/EC", "pke");
            a.functions = &["keygen"];
            a.quantum = Some(0);
            a
        }
        "slh-dsa (sphincs+)" => {
            let mut a = alg("SPHINCS+", "signature");
            a.functions = &["keygen", "sign", "verify"];
            a
        }
        "sm2" => {
            let mut a = alg("SM2", "pke");
            a.curve = "SM2".to_string();
            a.functions = &["keygen", "sign", "verify", "encrypt", "decrypt"];
            a.classical = Some(128);
            a.quantum = Some(0);
            a
        }
        _ => return None,
    };
    Some(a)
}

// Algorithm a certificate was signed with, from its registry-style name.
fn signature_alg(name: &str, oid: &str) -> Alg {
    let mut a = alg(name, "signature");
    a.functions = &["verify"];
    let (family, set) = match name.rsplit_once('-') {
        Some((f, s)) if f == "ML-DSA" => (f, s),
        _ => ("", ""),
    };
    if family == "ML-DSA" {
        return pqc("ML-DSA", "signature", set);
    }
    if !name.starts_with("SLH-DSA") {
        a.quantum = Some(0);
    }
    a.oid = oid.to_string();
    a
}

// ------------------------------------------------------------- components

fn prop(name: &str, value: &str) -> J {
    jobj! { "name" => J::s(name), "value" => J::s(value) }
}

fn algorithm_properties(a: &Alg) -> J {
    let mut members = vec![("primitive".to_string(), J::s(a.primitive))];
    if !a.parameter_set.is_empty() {
        members.push(("parameterSetIdentifier".to_string(), J::s(&a.parameter_set)));
    }
    if !a.curve.is_empty() {
        members.push(("curve".to_string(), J::s(&a.curve)));
    }
    if !a.functions.is_empty() {
        members.push((
            "cryptoFunctions".to_string(),
            J::Arr(a.functions.iter().map(|f| J::s(f)).collect()),
        ));
    }
    if let Some(level) = a.classical {
        members.push(("classicalSecurityLevel".to_string(), J::Num(level as f64)));
    }
    if let Some(level) = a.quantum {
        members.push(("nistQuantumSecurityLevel".to_string(), J::Num(level as f64)));
    }
    J::Obj(members)
}

fn crypto_properties(a: &Alg) -> J {
    let mut members = vec![
        ("assetType".to_string(), J::s("algorithm")),
        ("algorithmProperties".to_string(), algorithm_properties(a)),
    ];
    if !a.oid.is_empty() {
        members.push(("oid".to_string(), J::s(&a.oid)));
    }
    J::Obj(members)
}

// Evidence of one finding: the place, the line for a source match, and the
// matched pattern or collector note. Source text is never copied.
fn occurrence(f: &Finding) -> J {
    let mut members = vec![("location".to_string(), J::s(&f.asset))];
    let line = f
        .evidence
        .rsplit_once(':')
        .filter(|(path, _)| *path == f.asset)
        .and_then(|(_, n)| n.parse::<u32>().ok());
    if let Some(n) = line {
        members.push(("line".to_string(), J::Num(n as f64)));
        if let Some(needle) = f.detail.strip_prefix("pattern \"").and_then(|d| d.split('"').next()) {
            members.push(("additionalContext".to_string(), J::s(&format!("pattern {}", needle))));
        }
    } else if !f.evidence.starts_with("sha256:") && f.evidence != f.asset && f.evidence != "unreadable" {
        let context = f.evidence.strip_prefix(&f.asset).unwrap_or(&f.evidence).trim();
        if !context.is_empty() {
            members.push(("additionalContext".to_string(), J::s(context)));
        }
    }
    J::Obj(members)
}

fn evidence(findings: &[&Finding]) -> J {
    let mut seen: BTreeSet<String> = BTreeSet::new();
    let mut occurrences: Vec<J> = Vec::new();
    for f in findings {
        let o = occurrence(f);
        if seen.insert(o.dump()) && occurrences.len() < MAX_OCCURRENCES {
            occurrences.push(o);
        }
    }
    jobj! { "occurrences" => J::Arr(occurrences) }
}

fn sha256_hashes(findings: &[&Finding]) -> Option<J> {
    let digests: BTreeSet<&str> = findings
        .iter()
        .filter_map(|f| f.evidence.strip_prefix("sha256:"))
        .filter(|d| d.len() == 64)
        .collect();
    if digests.len() != 1 {
        return None;
    }
    Some(J::Arr(vec![jobj! {
        "alg" => J::s("SHA-256"),
        "content" => J::s(digests.iter().next().unwrap()),
    }]))
}

enum Kind {
    Algorithm,
    Protocol(&'static str),
    Material,
    Library,
    Application,
    File,
    Setting,
}

fn kind(asset: &Asset) -> Kind {
    let n = asset.name.as_str();
    let service = |s: &str| asset.services.iter().any(|v| v == s);
    if n.starts_with("tool:") || n.starts_with("process crypto usage") {
        Kind::Application
    } else if n.starts_with("Windows CNG:") {
        // The count of registered CNG algorithms: a property of the host.
        Kind::Setting
    } else if n.starts_with("kernel crypto API:") || asset.asset_type == "library" {
        Kind::Library
    } else if n.starts_with("sshd policy:") {
        Kind::Protocol("ssh")
    } else if asset.asset_type == "protocol" {
        Kind::Protocol("tls")
    } else if asset.asset_type == "related-crypto-material" {
        Kind::Material
    } else if asset.asset_type == "configuration" {
        Kind::File
    } else if service("operating environment") {
        Kind::Setting
    } else if asset.asset_type == "certificate" || service("authentication (trust anchors)") {
        // A certificate store, or a certificate the reader could not follow.
        Kind::File
    } else {
        Kind::Algorithm
    }
}

struct Builder {
    components: Vec<J>,
    refs: Vec<String>,
    depends: BTreeMap<String, BTreeSet<String>>,
    alg_refs: BTreeMap<String, String>, // CycloneDX algorithm name -> bom-ref
}

impl Builder {
    fn push(&mut self, bom_ref: &str, component: J) {
        self.refs.push(bom_ref.to_string());
        self.components.push(component);
    }

    fn link(&mut self, from: &str, to: &str) {
        self.depends
            .entry(from.to_string())
            .or_default()
            .insert(to.to_string());
    }

    // bom-ref of the algorithm component with this description; created on
    // first use for algorithms a certificate or a key refers to.
    fn algorithm_ref(&mut self, a: &Alg) -> String {
        if let Some(existing) = self.alg_refs.get(&a.name) {
            return existing.clone();
        }
        let bom_ref = format!("veloce-alg-{}", self.alg_refs.len() + 1);
        self.alg_refs.insert(a.name.clone(), bom_ref.clone());
        let component = jobj! {
            "type" => J::s("cryptographic-asset"),
            "bom-ref" => J::s(&bom_ref),
            "name" => J::s(&a.name),
            "cryptoProperties" => crypto_properties(a),
        };
        self.push(&bom_ref, component);
        bom_ref
    }
}

fn common_name(subject: &str) -> &str {
    subject
        .split(", ")
        .find_map(|part| part.strip_prefix("CN="))
        .unwrap_or(subject)
}

// RFC 3339 UTC timestamp of a UNIX time.
pub fn iso_timestamp(epoch: u64) -> String {
    let s = epoch % 86400;
    format!("{}T{:02}:{:02}:{:02}Z", iso_date(epoch), s / 3600, (s / 60) % 60, s % 60)
}

// A version 4 UUID. The standard library seeds RandomState from the
// operating system's random source; no other dependency is needed.
fn serial_number() -> String {
    let word = |salt: u64| {
        let mut h = std::collections::hash_map::RandomState::new().build_hasher();
        h.write_u64(salt);
        h.finish()
    };
    let (a, b) = (word(1), word(2));
    format!(
        "urn:uuid:{:08x}-{:04x}-4{:03x}-{:04x}-{:012x}",
        (a >> 32) as u32,
        (a >> 16) as u16,
        a & 0x0fff,
        ((b >> 48) & 0x3fff) | 0x8000,
        b & 0xffff_ffff_ffff
    )
}

#[allow(clippy::too_many_arguments)]
pub fn write(
    out: &Path,
    findings: &[Finding],
    eval: &Evaluation,
    host: &HostInfo,
    scope: &str,
    mode: &str,
    version: &str,
    now: u64,
) {
    let mut by_label: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    // A name only mentioned in a comment or documentation is not evidence
    // of the algorithm.
    for f in findings
        .iter()
        .filter(|f| f.service != "coverage limitation" && !f.provenance.starts_with("mentioned"))
    {
        by_label.entry(f.algorithm.as_str()).or_default().push(f);
    }
    let mut b = Builder {
        components: Vec::new(),
        refs: Vec::new(),
        depends: BTreeMap::new(),
        alg_refs: BTreeMap::new(),
    };

    // One component per evaluated asset.
    for (i, asset) in eval.assets.iter().enumerate() {
        let bom_ref = format!("veloce-asset-{}", i + 1);
        let empty: Vec<&Finding> = Vec::new();
        let hits = by_label.get(asset.name.as_str()).unwrap_or(&empty);
        let mut props = vec![
            prop("veloce:label", &asset.name),
            prop("veloce:classification", &asset.classification),
            prop("veloce:risk", &asset.risk),
            prop("veloce:priority", &asset.priority),
            prop("veloce:occurrences", &asset.occurrences.to_string()),
            prop("veloce:services", &asset.services.join("; ")),
        ];
        if !asset.target.is_empty() {
            props.push(prop("veloce:target", &asset.target));
        }
        // One key length when every observation agrees.
        let sizes: BTreeSet<u32> = hits.iter().map(|f| f.key_bits).collect();
        let bits = if sizes.len() == 1 { *sizes.iter().next().unwrap() } else { 0 };
        // The evidence of an SSH host key names its key type and curve.
        let hint = hits.first().map(|f| f.evidence.as_str()).unwrap_or("");

        let mut members: Vec<(String, J)> = Vec::new();
        let mut put = |k: &str, v: J| members.push((k.to_string(), v));
        match kind(asset) {
            Kind::Algorithm => {
                let a = describe(&asset.name, bits, "");
                b.alg_refs.entry(a.name.clone()).or_insert_with(|| bom_ref.clone());
                put("type", J::s("cryptographic-asset"));
                put("bom-ref", J::s(&bom_ref));
                put("name", J::s(&a.name));
                put("cryptoProperties", crypto_properties(&a));
            }
            Kind::Protocol(protocol) => {
                put("type", J::s("cryptographic-asset"));
                put("bom-ref", J::s(&bom_ref));
                put("name", J::s(&asset.name));
                put(
                    "cryptoProperties",
                    jobj! {
                        "assetType" => J::s("protocol"),
                        "protocolProperties" => jobj! { "type" => J::s(protocol) },
                    },
                );
            }
            Kind::Material => {
                let a = describe(&asset.name, bits, hint);
                let alg_ref = b.algorithm_ref(&a);
                b.link(&bom_ref, &alg_ref);
                let mut material = vec![
                    ("type".to_string(), J::s("public-key")),
                    ("algorithmRef".to_string(), J::s(&alg_ref)),
                ];
                if bits > 0 {
                    material.push(("size".to_string(), J::Num(bits as f64)));
                }
                material.push(("format".to_string(), J::s("OpenSSH")));
                put("type", J::s("cryptographic-asset"));
                put("bom-ref", J::s(&bom_ref));
                put("name", J::s(&asset.name));
                put(
                    "cryptoProperties",
                    jobj! {
                        "assetType" => J::s("related-crypto-material"),
                        "relatedCryptoMaterialProperties" => J::Obj(material),
                    },
                );
            }
            Kind::Library => {
                // "library: <product> (<file name>)" names the product.
                let product = asset
                    .name
                    .strip_prefix("library: ")
                    .map(|rest| rest.rsplit_once(" (").map(|(p, _)| p).unwrap_or(rest))
                    .unwrap_or(&asset.name);
                put("type", J::s("library"));
                put("bom-ref", J::s(&bom_ref));
                put("name", J::s(product));
                if let Some(hashes) = sha256_hashes(hits) {
                    put("hashes", hashes);
                }
            }
            Kind::Application => {
                put("type", J::s("application"));
                put("bom-ref", J::s(&bom_ref));
                put("name", J::s(asset.name.strip_prefix("tool: ").unwrap_or(&asset.name)));
            }
            Kind::File => {
                put("type", J::s("file"));
                put("bom-ref", J::s(&bom_ref));
                put("name", J::s(&asset.name));
            }
            Kind::Setting => {
                put("type", J::s("data"));
                put("bom-ref", J::s(&bom_ref));
                put("name", J::s(&asset.name));
                put(
                    "data",
                    J::Arr(vec![jobj! { "type" => J::s("configuration"), "name" => J::s(&asset.name) }]),
                );
            }
        }
        if asset.name.starts_with("kernel algorithm: ") {
            put("description", J::s("Registered with the Linux kernel crypto API"));
        }
        put("properties", J::Arr(props));
        put("evidence", evidence(hits));
        b.push(&bom_ref, J::Obj(members));
    }

    // One component per certificate, with its public key.
    let mut certs: BTreeMap<&str, Vec<&Finding>> = BTreeMap::new();
    for f in findings.iter().filter(|f| f.cert.is_some()) {
        certs.entry(f.evidence.as_str()).or_default().push(f);
    }
    for (n, (fingerprint, hits)) in certs.iter().enumerate() {
        let first = hits[0];
        let cert = first.cert.as_ref().unwrap();
        let cert_ref = format!("veloce-cert-{}", n + 1);
        let key_ref = format!("veloce-key-{}", n + 1);

        let key_alg = describe(&cert.key_algorithm, cert.key_bits, &cert.curve);
        let key_alg_ref = b.algorithm_ref(&key_alg);
        let mut key = vec![
            ("type".to_string(), J::s("public-key")),
            ("algorithmRef".to_string(), J::s(&key_alg_ref)),
        ];
        if cert.key_bits > 0 {
            key.push(("size".to_string(), J::Num(cert.key_bits as f64)));
        }
        key.push(("format".to_string(), J::s("X.509 SubjectPublicKeyInfo")));
        let name = common_name(&cert.subject);
        b.push(
            &key_ref,
            jobj! {
                "type" => J::s("cryptographic-asset"),
                "bom-ref" => J::s(&key_ref),
                "name" => J::s(&format!("{} public key", name)),
                "cryptoProperties" => jobj! {
                    "assetType" => J::s("related-crypto-material"),
                    "relatedCryptoMaterialProperties" => J::Obj(key),
                },
            },
        );
        b.link(&key_ref, &key_alg_ref);
        b.link(&cert_ref, &key_ref);

        let mut properties = vec![("subjectName".to_string(), J::s(&cert.subject))];
        properties.push(("issuerName".to_string(), J::s(&cert.issuer)));
        if !cert.not_before.is_empty() {
            properties.push(("notValidBefore".to_string(), J::s(&cert.not_before)));
        }
        if !cert.not_after.is_empty() {
            properties.push(("notValidAfter".to_string(), J::s(&cert.not_after)));
        }
        if !cert.signature_algorithm.is_empty() {
            let sig = signature_alg(&cert.signature_algorithm, &cert.signature_oid);
            let sig_ref = b.algorithm_ref(&sig);
            properties.push(("signatureAlgorithmRef".to_string(), J::s(&sig_ref)));
            b.link(&cert_ref, &sig_ref);
        }
        properties.push(("subjectPublicKeyRef".to_string(), J::s(&key_ref)));
        properties.push(("certificateFormat".to_string(), J::s("X.509")));

        let mut props = vec![
            prop("veloce:classification", &first.classification),
            prop("veloce:risk", &first.risk),
            prop("veloce:priority", crate::evaluation::priority(first)),
        ];
        let target = crate::evaluation::target(first);
        if !target.is_empty() {
            props.push(prop("veloce:target", target));
        }
        let mut members = vec![
            ("type".to_string(), J::s("cryptographic-asset")),
            ("bom-ref".to_string(), J::s(&cert_ref)),
            ("name".to_string(), J::s(name)),
        ];
        if let Some(hex) = fingerprint.strip_prefix("sha256:") {
            members.push((
                "hashes".to_string(),
                J::Arr(vec![jobj! { "alg" => J::s("SHA-256"), "content" => J::s(hex) }]),
            ));
        }
        members.push((
            "cryptoProperties".to_string(),
            jobj! {
                "assetType" => J::s("certificate"),
                "certificateProperties" => J::Obj(properties),
            },
        ));
        members.push(("properties".to_string(), J::Arr(props)));
        members.push(("evidence".to_string(), evidence(hits)));
        b.push(&cert_ref, J::Obj(members));
    }

    // One component per private-key file (PEM "BEGIN ... PRIVATE KEY"),
    // pointing at its algorithm. A key only named in a comment or a
    // document is not one.
    let mut keys: BTreeMap<(&str, &str), Vec<&Finding>> = BTreeMap::new();
    for f in findings.iter().filter(|f| {
        f.service == "key material at rest" && !f.provenance.starts_with("mentioned")
    }) {
        keys.entry((f.asset.as_str(), f.algorithm.as_str())).or_default().push(f);
    }
    for (n, ((file, label), hits)) in keys.iter().enumerate() {
        let key_ref = format!("veloce-private-key-{}", n + 1);
        let a = describe(label, 0, "");
        let alg_ref = b.algorithm_ref(&a);
        b.link(&key_ref, &alg_ref);
        let file_name = Path::new(file)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| file.to_string());
        let first = hits[0];
        let mut props = vec![
            prop("veloce:classification", &first.classification),
            prop("veloce:risk", &first.risk),
            prop("veloce:priority", crate::evaluation::priority(first)),
        ];
        let target = crate::evaluation::target(first);
        if !target.is_empty() {
            props.push(prop("veloce:target", target));
        }
        b.push(
            &key_ref,
            jobj! {
                "type" => J::s("cryptographic-asset"),
                "bom-ref" => J::s(&key_ref),
                "name" => J::s(&format!("{} private key ({})", a.name, file_name)),
                "cryptoProperties" => jobj! {
                    "assetType" => J::s("related-crypto-material"),
                    "relatedCryptoMaterialProperties" => jobj! {
                        "type" => J::s("private-key"),
                        "algorithmRef" => J::s(&alg_ref),
                        "format" => J::s("PEM"),
                    },
                },
                "properties" => J::Arr(props),
                "evidence" => evidence(hits),
            },
        );
    }

    // The subject of the BOM and the dependency graph: the subject uses every
    // discovered asset; certificates and keys point at their algorithms.
    let subject_ref = "veloce-subject";
    let host_scope = mode != "scan";
    let subject_name = if host_scope {
        host.hostname.clone()
    } else {
        Path::new(scope)
            .file_name()
            .map(|n| n.to_string_lossy().to_string())
            .unwrap_or_else(|| scope.to_string())
    };
    let mut dependencies: Vec<J> = vec![jobj! {
        "ref" => J::s(subject_ref),
        "dependsOn" => J::Arr(b.refs.iter().map(|r| J::s(r)).collect()),
    }];
    for r in &b.refs {
        let mut entry = vec![("ref".to_string(), J::s(r))];
        if let Some(targets) = b.depends.get(r) {
            entry.push((
                "dependsOn".to_string(),
                J::Arr(targets.iter().map(|t| J::s(t)).collect()),
            ));
        }
        dependencies.push(J::Obj(entry));
    }

    let mut meta_props = vec![
        prop("veloce:scan-mode", mode),
        prop("veloce:scan-scope", scope),
        prop("veloce:operating-system", &host.os_label()),
        prop("veloce:architecture", &host.arch),
        prop("veloce:rule-version", crate::evaluation::RULE_VERSION),
    ];
    for (asset, limitation) in &eval.blind_spots {
        meta_props.push(prop("veloce:blind-spot", &format!("{}: {}", asset, limitation)));
    }
    let bom = jobj! {
        "$schema" => J::s("http://cyclonedx.org/schema/bom-1.6.schema.json"),
        "bomFormat" => J::s("CycloneDX"),
        "specVersion" => J::s("1.6"),
        "serialNumber" => J::s(&serial_number()),
        "version" => J::Num(1.0),
        "metadata" => jobj! {
            "timestamp" => J::s(&iso_timestamp(now)),
            "lifecycles" => J::Arr(vec![jobj! { "phase" => J::s("discovery") }]),
            "tools" => jobj! {
                "components" => J::Arr(vec![jobj! {
                    "type" => J::s("application"),
                    "name" => J::s("qSearch"),
                    "version" => J::s(version),
                    "supplier" => jobj! { "name" => J::s("Lightrider Inc") },
                }]),
            },
            "component" => jobj! {
                "type" => J::s(if host_scope { "device" } else { "application" }),
                "bom-ref" => J::s(subject_ref),
                "name" => J::s(&subject_name),
                "description" => J::s(&format!("qSearch scope: {}", scope)),
            },
            "properties" => J::Arr(meta_props),
        },
        "components" => J::Arr(b.components),
        "dependencies" => J::Arr(dependencies),
    };
    fs::write(out.join("cbom.cdx.json"), bom.pretty()).expect("write cbom.cdx.json");
}

#[cfg(test)]
mod tests {
    use super::describe;

    #[test]
    fn tls_check_groups_have_a_primitive() {
        for (label, name, set) in [("SecP384r1MLKEM1024 hybrid", "SecP384r1MLKEM1024", "1024"),
                                   ("SecP256r1MLKEM768 hybrid", "SecP256r1MLKEM768", "768"),
                                   ("X25519MLKEM768 hybrid", "X25519MLKEM768", "768")] {
            let a = describe(label, 0, "");
            assert_eq!((a.name.as_str(), a.primitive, a.parameter_set.as_str()), (name, "kem", set), "{}", label);
        }
        assert_eq!(describe("ML-KEM-1024", 0, "").primitive, "kem");
        assert_eq!(describe("ML-DSA-87", 0, "").primitive, "signature");
        assert_eq!(describe("ECDSA/ECDH P-384", 0, "").primitive, "pke");
    }

    /// The network discovery (range scan and traffic) names map to a
    /// CycloneDX primitive too.
    #[test]
    fn network_discovery_names_have_a_primitive() {
        for label in ["X25519MLKEM768 hybrid", "SecP256r1MLKEM768 hybrid", "SecP384r1MLKEM1024 hybrid",
                      "sntrup761x25519 hybrid", "X25519", "X448", "ECDH", "ECDSA/ECDH P-256",
                      "ECDSA/ECDH P-384", "ECDSA/ECDH P-521", "DH", "DH-1024", "DH-2048", "DH-3072",
                      "DH-4096", "DH-6144", "DH-8192", "RSA", "RSA-2048", "DSA", "Ed25519", "Ed448",
                      "ML-KEM-768", "ML-KEM-1024", "ML-DSA-65"] {
            let a = describe(label, 0, "");
            assert_ne!(a.primitive, "unknown", "{} has no primitive", label);
        }
    }

    /// Every algorithm a pattern or the key collector can report has a
    /// CycloneDX primitive: AQtive Guard maps components by primitive, so
    /// "unknown" would be left out of its inventory.
    #[test]
    fn every_reported_algorithm_has_a_primitive() {
        let mut names: Vec<String> = crate::patterns::PATTERNS
            .iter()
            .filter(|p| p.classification != "context")
            .map(|p| p.algorithm.to_string())
            .collect();
        for extra in ["RSA-1024", "RSA-2048", "RSA-3072", "RSA-4096", "DSA-1024", "DSA-2048", "DSA-3072",
                      "ECDSA/ECDH P-256", "ECDSA/ECDH P-384", "ECDSA/ECDH P-521", "ECDSA/ECDH secp256k1",
                      "ECDSA/ECDH brainpoolP256r1", "SM2", "Ed25519", "Ed448", "X25519", "X448",
                      "ML-DSA-44", "ML-DSA-65", "ML-DSA-87", "ML-KEM-768", "SLH-DSA"] {
            names.push(extra.to_string());
        }
        names.sort();
        names.dedup();
        let unknown: Vec<&String> = names.iter().filter(|n| describe(n, 0, "").primitive == "unknown").collect();
        assert!(unknown.is_empty(), "no CBOM primitive for: {:?}", unknown);
    }
}
