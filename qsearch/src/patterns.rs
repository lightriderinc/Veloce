// qSearch detection targets (spec 4.4): quantum-vulnerable usage flagged
// RSA / DH / ECDH / ECDSA plus small-key symmetric and weak digests;
// ML-KEM / ML-DSA usage recognized and reported as PQC-ready.

pub struct Pattern {
    pub needle: &'static str,
    pub algorithm: &'static str,
    pub service: &'static str, // cryptographic service (spec 4.3)
    pub classification: &'static str, // quantum-vulnerable | pqc-ready | context
    pub risk: &'static str,    // high | medium | info
}

pub const PATTERNS: &[Pattern] = &[
    // RSA
    Pattern { needle: "RSA_generate_key", algorithm: "RSA", service: "key establishment / digital signature", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "rsa.GenerateKey", algorithm: "RSA", service: "key establishment / digital signature", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "generate_private_key", algorithm: "RSA/EC (library keygen)", service: "key establishment / digital signature", classification: "quantum-vulnerable", risk: "medium" },
    Pattern { needle: "BEGIN RSA PRIVATE KEY", algorithm: "RSA", service: "key material at rest", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "BEGIN EC PRIVATE KEY", algorithm: "EC (ECDSA/ECDH)", service: "key material at rest", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "BEGIN DSA PRIVATE KEY", algorithm: "DSA", service: "key material at rest", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "rsa_public_encrypt", algorithm: "RSA", service: "encrypted connection", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "RSA_public_encrypt", algorithm: "RSA", service: "encrypted connection", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "RSA-2048", algorithm: "RSA-2048", service: "key establishment", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "RSA-4096", algorithm: "RSA-4096", service: "key establishment", classification: "quantum-vulnerable", risk: "high" },
    // ECDSA / ECDH / EC curves
    Pattern { needle: "ECDSA_sign", algorithm: "ECDSA", service: "digital signature", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "ecdsa.SignASN1", algorithm: "ECDSA", service: "digital signature", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "ECDH_compute_key", algorithm: "ECDH", service: "key establishment", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "secp256r1", algorithm: "ECDSA/ECDH P-256", service: "key establishment / digital signature", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "prime256v1", algorithm: "ECDSA/ECDH P-256", service: "key establishment / digital signature", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "secp384r1", algorithm: "ECDSA/ECDH P-384", service: "key establishment / digital signature", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "SECP256R1", algorithm: "ECDSA/ECDH P-256", service: "key establishment / digital signature", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "curve25519", algorithm: "X25519", service: "key establishment", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "X25519", algorithm: "X25519", service: "key establishment", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "ed25519", algorithm: "Ed25519", service: "digital signature", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "Ed25519", algorithm: "Ed25519", service: "digital signature", classification: "quantum-vulnerable", risk: "high" },
    // Finite-field DH
    Pattern { needle: "DH_generate_key", algorithm: "DH", service: "key establishment", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "DiffieHellman", algorithm: "DH", service: "key establishment", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "ECDiffieHellman", algorithm: "ECDH", service: "key establishment", classification: "quantum-vulnerable", risk: "high" },
    Pattern { needle: "ECDsa", algorithm: "ECDSA", service: "digital signature", classification: "quantum-vulnerable", risk: "high" },
    // Legacy symmetric / digests (CNSA hygiene)
    Pattern { needle: "DES_ede3", algorithm: "3DES", service: "encrypted connection", classification: "quantum-vulnerable", risk: "medium" },
    Pattern { needle: "EVP_des_ede3", algorithm: "3DES", service: "encrypted connection", classification: "quantum-vulnerable", risk: "medium" },
    Pattern { needle: "RC4", algorithm: "RC4", service: "encrypted connection", classification: "quantum-vulnerable", risk: "medium" },
    Pattern { needle: "MD5", algorithm: "MD5", service: "digest", classification: "quantum-vulnerable", risk: "medium" },
    Pattern { needle: "HmacMD5", algorithm: "MD5", service: "digest", classification: "quantum-vulnerable", risk: "medium" },
    // PQC-ready
    Pattern { needle: "ML-KEM", algorithm: "ML-KEM", service: "key establishment", classification: "pqc-ready", risk: "info" },
    Pattern { needle: "MlKem", algorithm: "ML-KEM", service: "key establishment", classification: "pqc-ready", risk: "info" },
    Pattern { needle: "mlkem", algorithm: "ML-KEM", service: "key establishment", classification: "pqc-ready", risk: "info" },
    Pattern { needle: "Kyber", algorithm: "ML-KEM (Kyber)", service: "key establishment", classification: "pqc-ready", risk: "info" },
    Pattern { needle: "ML-DSA", algorithm: "ML-DSA", service: "digital signature", classification: "pqc-ready", risk: "info" },
    Pattern { needle: "MlDsa", algorithm: "ML-DSA", service: "digital signature", classification: "pqc-ready", risk: "info" },
    Pattern { needle: "Dilithium", algorithm: "ML-DSA (Dilithium)", service: "digital signature", classification: "pqc-ready", risk: "info" },
    Pattern { needle: "X25519MLKEM768", algorithm: "X25519MLKEM768 hybrid", service: "key establishment (TLS 1.3 hybrid)", classification: "pqc-ready", risk: "info" },
    Pattern { needle: "SecP256r1MLKEM768", algorithm: "X25519MLKEM768 hybrid", service: "key establishment (TLS 1.3 hybrid)", classification: "pqc-ready", risk: "info" },
    Pattern { needle: "SecP384r1MLKEM1024", algorithm: "X25519MLKEM768 hybrid", service: "key establishment (TLS 1.3 hybrid)", classification: "pqc-ready", risk: "info" },
    Pattern { needle: "X25519Kyber768", algorithm: "X25519MLKEM768 hybrid", service: "key establishment (TLS 1.3 hybrid)", classification: "pqc-ready", risk: "info" },
    // Library context
    Pattern { needle: "openssl/ssl.h", algorithm: "TLS (OpenSSL)", service: "encrypted connection", classification: "context", risk: "medium" },
    Pattern { needle: "import ssl", algorithm: "TLS (Python ssl)", service: "encrypted connection", classification: "context", risk: "medium" },
    Pattern { needle: "from cryptography", algorithm: "pyca/cryptography", service: "library usage", classification: "context", risk: "medium" },
    Pattern { needle: "wolfssl", algorithm: "wolfSSL", service: "library usage", classification: "context", risk: "medium" },
    Pattern { needle: "mbedtls", algorithm: "Mbed TLS", service: "library usage", classification: "context", risk: "medium" },
];

// One match of a pattern on a line: byte range [start, end).
pub struct Match {
    pub pattern: usize,
    pub start: usize,
    pub end: usize,
}

// Every pattern found on the line, as a whole name:
// * the character before the name is not a letter or digit, so "SRC4" is
//   not RC4 and "TCPMD5Sig" is not MD5; a camelCase join is a word
//   boundary too, so "signatureEd25519" is Ed25519 (a following "_", "-",
//   "." or digit is fine: "RSA_generate_key_ex", "MlKem768");
// * where names overlap, the longer one wins, so "X25519MLKEM768" is the
//   post-quantum hybrid and not also X25519, and "ECDiffieHellman" is ECDH
//   and not also DH.
// * long lines of base64 (PEM and key data) are ignored: "RC4" or "MD5"
//   appear in them by chance.
pub fn find_matches(line: &str) -> Vec<Match> {
    let bytes = line.as_bytes();
    let mut found: Vec<Match> = Vec::new();
    for (index, p) in PATTERNS.iter().enumerate() {
        // contains() has a fast SIMD path; find() runs only on a hit.
        if !line.contains(p.needle) {
            continue;
        }
        let mut from = 0;
        while let Some(offset) = line[from..].find(p.needle) {
            let start = from + offset;
            let end = start + p.needle.len();
            let before = if start == 0 { b' ' } else { bytes[start - 1] };
            let camel_join = before.is_ascii_lowercase() && p.needle.as_bytes()[0].is_ascii_uppercase();
            if !before.is_ascii_alphanumeric() || camel_join {
                found.push(Match { pattern: index, start, end });
            }
            from = start + 1; // needles are ASCII: start + 1 is a char boundary
        }
    }
    if !found.is_empty() && is_base64_data(line) {
        return Vec::new();
    }
    let longer_covers = |m: &Match, o: &Match| {
        o.pattern != m.pattern && o.start <= m.start && o.end >= m.end && o.end - o.start > m.end - m.start
    };
    let keep: Vec<bool> = found.iter().map(|m| !found.iter().any(|o| longer_covers(m, o))).collect();
    found.into_iter().zip(keep).filter(|(_, k)| *k).map(|(m, _)| m).collect()
}

fn is_base64_data(line: &str) -> bool {
    let t = line.trim();
    t.len() >= 40 && t.bytes().all(|c| c.is_ascii_alphanumeric() || matches!(c, b'+' | b'/' | b'='))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn names(line: &str) -> Vec<&'static str> {
        let mut v: Vec<&str> = find_matches(line).iter().map(|m| PATTERNS[m.pattern].algorithm).collect();
        v.sort();
        v.dedup();
        v
    }

    #[test]
    fn whole_names_and_longest_match() {
        assert_eq!(names("groups = X25519MLKEM768:X25519"), ["X25519", "X25519MLKEM768 hybrid"]);
        assert_eq!(names("tls.X25519MLKEM768"), ["X25519MLKEM768 hybrid"]);
        assert_eq!(names("var dh = new ECDiffieHellman();"), ["ECDH"]);
        assert_eq!(names("SRC4 = 1; TCPMD5Sig; pkcs8X25519"), Vec::<&str>::new());
        assert_eq!(names("if sigType == signatureEd25519 {"), ["Ed25519"]);
        assert_eq!(names("MIIEvQIBADANBgkqhkiG9w0BAQEFAASCBKcwggSjAgEAAoIBAQC7RC4kMD5x"), Vec::<&str>::new());
        assert_eq!(names("RC4_set_key(); EVP_des_ede3_cbc()"), ["3DES", "RC4"]);
        assert_eq!(names("MlKem768.generate()"), ["ML-KEM"]);
        assert_eq!(names("Mac.getInstance(\"HmacMD5\")"), ["MD5"]);
        assert_eq!(names("ssh-ed25519 AAAA"), ["Ed25519"]);
    }
}

// File extensions scanned as source (spec 4.1 source-code collector).
pub const SOURCE_EXTS: &[&str] = &[
    "c", "h", "cpp", "hpp", "cc", "hh", "rs", "go", "py", "js", "ts", "java",
    "cs", "rb", "php", "swift", "kt", "scala", "m", "mm", "sh", "yaml", "yml",
    "toml", "json", "cfg", "conf", "ini", "tf", "gradle", "cmake", "txt",
    "md", "xml", "properties", "env",
];
