// qSearch detection targets (spec 4.4): quantum-vulnerable usage flagged
// RSA / DH / ECDH / ECDSA / DSA plus small-key symmetric and weak digests;
// ML-KEM / ML-DSA / SLH-DSA usage recognized and reported as PQC-ready.
// Key files and certificates are identified by structure in keys.rs.
//
// Matching rules, per pattern:
//   word     the needle must not touch a letter, digit or '_' on a side
//            where the needle itself starts or ends with one
//   any_case the needle (written in lower case here) matches in any case

pub struct Pattern {
    pub needle: &'static str,
    pub algorithm: &'static str,
    pub service: &'static str, // cryptographic service (spec 4.3)
    pub classification: &'static str, // quantum-vulnerable | pqc-ready | context
    pub risk: &'static str,    // high | medium | info
    pub word: bool,
    pub any_case: bool,
    /// Not a match when the needle comes right after this text ("" for none).
    pub not_after: &'static str,
}

const fn p(needle: &'static str, algorithm: &'static str, service: &'static str, classification: &'static str, risk: &'static str) -> Pattern {
    Pattern { needle, algorithm, service, classification, risk, word: false, any_case: false, not_after: "" }
}

/// Exact case, anywhere except right after `not_after`.
const fn pn(needle: &'static str, not_after: &'static str, algorithm: &'static str, service: &'static str, classification: &'static str, risk: &'static str) -> Pattern {
    Pattern { needle, algorithm, service, classification, risk, word: false, any_case: false, not_after }
}

/// Whole word, exact case.
const fn w(needle: &'static str, algorithm: &'static str, service: &'static str, classification: &'static str, risk: &'static str) -> Pattern {
    Pattern { needle, algorithm, service, classification, risk, word: true, any_case: false, not_after: "" }
}

/// Any case; the needle is written in lower case.
const fn i(needle: &'static str, algorithm: &'static str, service: &'static str, classification: &'static str, risk: &'static str) -> Pattern {
    Pattern { needle, algorithm, service, classification, risk, word: false, any_case: true, not_after: "" }
}

/// Whole word, any case; the needle is written in lower case.
const fn wi(needle: &'static str, algorithm: &'static str, service: &'static str, classification: &'static str, risk: &'static str) -> Pattern {
    Pattern { needle, algorithm, service, classification, risk, word: true, any_case: true, not_after: "" }
}

const QV: &str = "quantum-vulnerable";
const PQ: &str = "pqc-ready";
const CTX: &str = "context";
pub const QS: &str = "quantum-safe";

pub const KE_SIG: &str = "key establishment / digital signature";
const KE: &str = "key establishment";
const SIG: &str = "digital signature";
const JWT: &str = "digital signature (JWT)";
const ENC: &str = "encrypted connection";
const TLS_AUTH: &str = "authentication (TLS cipher suite)";
const SSH_HOST: &str = "authentication (SSH host key)";
const DIGEST: &str = "digest";
const SYM: &str = "symmetric encryption";
const MAC: &str = "message authentication";
const KDF: &str = "key derivation / password hashing";

/// The service label for a finding's service text, as a constant.
pub fn service_name(service: &str) -> &'static str {
    [KE_SIG, KE, SIG, JWT, ENC, TLS_AUTH, SSH_HOST, DIGEST].into_iter().find(|&s| s == service).unwrap_or(KE_SIG)
}

pub const PATTERNS: &[Pattern] = &[
    // RSA
    p("RSA_generate_key", "RSA", KE_SIG, QV, "high"),
    p("rsa.GenerateKey", "RSA", KE_SIG, QV, "high"),
    p("generate_private_key", "RSA/EC (library keygen)", KE_SIG, QV, "medium"),
    // pyca/cryptography names the family in the module: rsa.generate_private_key(...).
    p("rsa.generate_private_key", "RSA", KE_SIG, QV, "high"),
    p("ec.generate_private_key", "ECDSA/ECDH", KE_SIG, QV, "high"),
    p("rsa_public_encrypt", "RSA", ENC, QV, "high"),
    p("RSA_public_encrypt", "RSA", ENC, QV, "high"),
    p("getInstance(\"RSA", "RSA", KE_SIG, QV, "high"),
    p("withRSA", "RSA", SIG, QV, "high"),
    p("generateKeyPairSync('rsa", "RSA", KE_SIG, QV, "high"),
    p("generateKeyPairSync(\"rsa", "RSA", KE_SIG, QV, "high"),
    p("generateKeyPair('rsa", "RSA", KE_SIG, QV, "high"),
    p("generateKeyPair(\"rsa", "RSA", KE_SIG, QV, "high"),
    w("modulusLength", "RSA", KE_SIG, QV, "high"),
    // RSA-OAEP wraps a key for a recipient (JWE, CMS): key establishment.
    w("RSA-OAEP", "RSA", KE, QV, "high"),
    w("RSA-PSS", "RSA", SIG, QV, "high"),
    w("RSASSA-PKCS1-v1_5", "RSA", SIG, QV, "high"),
    w("RSA-1024", "RSA-1024", KE, QV, "high"),
    w("RSA-2048", "RSA-2048", KE, QV, "high"),
    w("RSA-3072", "RSA-3072", KE, QV, "high"),
    w("RSA-4096", "RSA-4096", KE, QV, "high"),
    w("ECDHE-RSA", "RSA", TLS_AUTH, QV, "high"),
    w("ssh-rsa", "RSA", SSH_HOST, QV, "high"),
    p("ssh_host_rsa_key", "RSA", SSH_HOST, QV, "high"),
    // JWT / JOSE algorithm names
    w("RS256", "RSA (JWT RS256)", JWT, QV, "high"),
    w("RS384", "RSA (JWT RS384)", JWT, QV, "high"),
    w("RS512", "RSA (JWT RS512)", JWT, QV, "high"),
    w("PS256", "RSA (JWT PS256)", JWT, QV, "high"),
    w("PS384", "RSA (JWT PS384)", JWT, QV, "high"),
    w("PS512", "RSA (JWT PS512)", JWT, QV, "high"),
    w("ES256", "ECDSA P-256 (JWT ES256)", JWT, QV, "high"),
    w("ES384", "ECDSA P-384 (JWT ES384)", JWT, QV, "high"),
    w("ES512", "ECDSA P-521 (JWT ES512)", JWT, QV, "high"),
    // ECDSA / ECDH / EC curves
    p("ECDSA_sign", "ECDSA", SIG, QV, "high"),
    p("ecdsa.Sign", "ECDSA", SIG, QV, "high"),
    p("ecdsa.GenerateKey", "ECDSA", SIG, QV, "high"),
    p("withECDSA", "ECDSA", SIG, QV, "high"),
    p("ECDH_compute_key", "ECDH", KE, QV, "high"),
    p("createECDH", "ECDH", KE, QV, "high"),
    w("ECDHE", "ECDH", KE, QV, "high"),
    w("ECDHE-ECDSA", "ECDSA", TLS_AUTH, QV, "high"),
    p("getInstance(\"EC", "ECDSA/ECDH", KE_SIG, QV, "high"),
    p("generateKeyPairSync('ec'", "ECDSA/ECDH", KE_SIG, QV, "high"),
    p("generateKeyPairSync(\"ec\"", "ECDSA/ECDH", KE_SIG, QV, "high"),
    p("generateKeyPair('ec'", "ECDSA/ECDH", KE_SIG, QV, "high"),
    p("generateKeyPair(\"ec\"", "ECDSA/ECDH", KE_SIG, QV, "high"),
    p("ssh_host_ecdsa_key", "ECDSA", SSH_HOST, QV, "high"),
    i("secp256r1", "ECDSA/ECDH P-256", KE_SIG, QV, "high"),
    i("prime256v1", "ECDSA/ECDH P-256", KE_SIG, QV, "high"),
    i("secp384r1", "ECDSA/ECDH P-384", KE_SIG, QV, "high"),
    i("secp521r1", "ECDSA/ECDH P-521", KE_SIG, QV, "high"),
    i("secp256k1", "ECDSA/ECDH secp256k1", KE_SIG, QV, "high"),
    wi("nistp256", "ECDSA/ECDH P-256", KE_SIG, QV, "high"),
    wi("nistp384", "ECDSA/ECDH P-384", KE_SIG, QV, "high"),
    wi("nistp521", "ECDSA/ECDH P-521", KE_SIG, QV, "high"),
    w("P-256", "ECDSA/ECDH P-256", KE_SIG, QV, "high"),
    w("P-384", "ECDSA/ECDH P-384", KE_SIG, QV, "high"),
    w("P-521", "ECDSA/ECDH P-521", KE_SIG, QV, "high"),
    p("elliptic.P256", "ECDSA/ECDH P-256", KE_SIG, QV, "high"),
    p("elliptic.P384", "ECDSA/ECDH P-384", KE_SIG, QV, "high"),
    p("elliptic.P521", "ECDSA/ECDH P-521", KE_SIG, QV, "high"),
    p("ecdh.P256", "ECDSA/ECDH P-256", KE, QV, "high"),
    p("ecdh.P384", "ECDSA/ECDH P-384", KE, QV, "high"),
    p("ecdh.P521", "ECDSA/ECDH P-521", KE, QV, "high"),
    i("curve25519", "X25519", KE, QV, "high"),
    wi("x25519", "X25519", KE, QV, "high"),
    i("ed25519", "Ed25519", SIG, QV, "high"),
    // Finite-field DH and DSA
    p("DH_generate_key", "DH", KE, QV, "high"),
    // Not right after "EC", so .NET's ECDiffieHellman is not taken for finite-field DH.
    pn("DiffieHellman", "EC", "DH", KE, QV, "high"),
    wi("ffdhe2048", "DH", KE, QV, "high"),
    wi("ffdhe3072", "DH", KE, QV, "high"),
    wi("ffdhe4096", "DH", KE, QV, "high"),
    wi("dhparam", "DH", KE, QV, "high"),
    p("getInstance(\"DSA", "DSA", SIG, QV, "high"),
    p("withDSA", "DSA", SIG, QV, "high"),
    p("DSA_generate_key", "DSA", SIG, QV, "high"),
    w("ssh-dss", "DSA", SSH_HOST, QV, "high"),
    // Legacy symmetric / digests (CNSA hygiene)
    p("DES_ede3", "3DES", ENC, QV, "medium"),
    p("EVP_des_ede3", "3DES", ENC, QV, "medium"),
    w("DESede", "3DES", ENC, QV, "medium"),
    w("TripleDES", "3DES", ENC, QV, "medium"),
    w("3DES", "3DES", ENC, QV, "medium"),
    w("DES3", "3DES", ENC, QV, "medium"),
    wi("des-ede3", "3DES", ENC, QV, "medium"),
    p("DES.new", "DES", ENC, QV, "medium"),
    p("getInstance(\"DES\"", "DES", ENC, QV, "medium"),
    p("getInstance(\"DES/", "DES", ENC, QV, "medium"),
    p("EVP_des_cbc", "DES", ENC, QV, "medium"),
    p("EVP_des_ecb", "DES", ENC, QV, "medium"),
    wi("des-cbc", "DES", ENC, QV, "medium"),
    wi("des-ecb", "DES", ENC, QV, "medium"),
    wi("rc4", "RC4", ENC, QV, "medium"),
    wi("arc4", "RC4", ENC, QV, "medium"),
    wi("md5", "MD5", DIGEST, QV, "medium"),
    wi("sha1", "SHA-1", DIGEST, QV, "medium"),
    w("SHA-1", "SHA-1", DIGEST, QV, "medium"),
    // .NET (System.Security.Cryptography). Class names match whole, so
    // TripleDESCryptoServiceProvider is not also reported as single DES.
    w("RSACryptoServiceProvider", "RSA", KE_SIG, QV, "high"),
    w("RSA.Create", "RSA", KE_SIG, QV, "high"),
    w("RSACng", "RSA", KE_SIG, QV, "high"),
    w("RSAOpenSsl", "RSA", KE_SIG, QV, "high"),
    w("ECDsa.Create", "ECDSA", SIG, QV, "high"),
    w("ECDsaCng", "ECDSA", SIG, QV, "high"),
    w("ECDsaOpenSsl", "ECDSA", SIG, QV, "high"),
    p("ECDiffieHellman", "ECDH", KE, QV, "high"),
    w("DSACryptoServiceProvider", "DSA", SIG, QV, "high"),
    w("DSA.Create", "DSA", SIG, QV, "high"),
    w("DSACng", "DSA", SIG, QV, "high"),
    w("MD5CryptoServiceProvider", "MD5", DIGEST, QV, "medium"),
    w("HmacMD5", "MD5", DIGEST, QV, "medium"),
    w("SHA1CryptoServiceProvider", "SHA-1", DIGEST, QV, "medium"),
    w("SHA1Managed", "SHA-1", DIGEST, QV, "medium"),
    w("SHA1Cng", "SHA-1", DIGEST, QV, "medium"),
    w("TripleDESCryptoServiceProvider", "3DES", ENC, QV, "medium"),
    w("TripleDESCng", "3DES", ENC, QV, "medium"),
    w("DESCryptoServiceProvider", "DES", ENC, QV, "medium"),
    w("DES.Create", "DES", ENC, QV, "medium"),
    w("RC2CryptoServiceProvider", "RC2", ENC, QV, "medium"),
    // PQC-ready
    wi("x25519mlkem768", "X25519MLKEM768 hybrid", "key establishment (TLS 1.3 hybrid)", PQ, "info"),
    wi("mlkem768x25519", "X25519MLKEM768 hybrid", "key establishment (SSH hybrid)", PQ, "info"),
    // The NIST-curve hybrids (CNSA 2.0 uses SecP384r1MLKEM1024) and the
    // draft name Chrome and Cloudflare used before X25519MLKEM768.
    wi("secp256r1mlkem768", "SecP256r1MLKEM768 hybrid", "key establishment (TLS 1.3 hybrid)", PQ, "info"),
    wi("secp384r1mlkem1024", "SecP384r1MLKEM1024 hybrid", "key establishment (TLS 1.3 hybrid)", PQ, "info"),
    wi("x25519kyber768", "X25519MLKEM768 hybrid", "key establishment (TLS 1.3 hybrid, draft Kyber)", PQ, "info"),
    i("ml-kem", "ML-KEM", KE, PQ, "info"),
    i("ml_kem", "ML-KEM", KE, PQ, "info"),
    i("mlkem", "ML-KEM", KE, PQ, "info"),
    i("kyber", "ML-KEM (Kyber)", KE, PQ, "info"),
    i("ml-dsa", "ML-DSA", SIG, PQ, "info"),
    i("ml_dsa", "ML-DSA", SIG, PQ, "info"),
    i("mldsa", "ML-DSA", SIG, PQ, "info"),
    i("dilithium", "ML-DSA (Dilithium)", SIG, PQ, "info"),
    i("slh-dsa", "SLH-DSA", SIG, PQ, "info"),
    i("slh_dsa", "SLH-DSA", SIG, PQ, "info"),
    i("sphincs", "SLH-DSA (SPHINCS+)", SIG, PQ, "info"),
    // Quantum-safe: listed for a full inventory, never counted as a risk.
    // AES with the key size written in the name.
    wi("aes-128", "AES-128", SYM, QS, "info"),
    wi("aes-192", "AES-192", SYM, QS, "info"),
    wi("aes-256", "AES-256", SYM, QS, "info"),
    i("aes_128", "AES-128", SYM, QS, "info"),
    i("aes_192", "AES-192", SYM, QS, "info"),
    i("aes_256", "AES-256", SYM, QS, "info"),
    wi("aes128", "AES-128", SYM, QS, "info"),
    wi("aes192", "AES-192", SYM, QS, "info"),
    wi("aes256", "AES-256", SYM, QS, "info"),
    p("Aes128Gcm", "AES-128", SYM, QS, "info"),
    p("Aes256Gcm", "AES-256", SYM, QS, "info"),
    // AES where the code does not name the key size.
    p("AESGCM", "AES", SYM, QS, "info"),
    p("AESCCM", "AES", SYM, QS, "info"),
    p("AESSIV", "AES", SYM, QS, "info"),
    p("AESOCB3", "AES", SYM, QS, "info"),
    p("AES.new(", "AES", SYM, QS, "info"),
    p("algorithms.AES(", "AES", SYM, QS, "info"),
    p("aes.NewCipher", "AES", SYM, QS, "info"),
    p("getInstance(\"AES", "AES", SYM, QS, "info"),
    w("Aes.Create", "AES", SYM, QS, "info"),
    w("AesGcm", "AES", SYM, QS, "info"),
    w("AesCcm", "AES", SYM, QS, "info"),
    w("AesManaged", "AES", SYM, QS, "info"),
    w("AesCryptoServiceProvider", "AES", SYM, QS, "info"),
    i("chacha20", "ChaCha20", SYM, QS, "info"),
    // Hashes.
    wi("sha224", "SHA-224", DIGEST, QS, "info"),
    wi("sha-224", "SHA-224", DIGEST, QS, "info"),
    wi("sha256", "SHA-256", DIGEST, QS, "info"),
    wi("sha-256", "SHA-256", DIGEST, QS, "info"),
    wi("sha384", "SHA-384", DIGEST, QS, "info"),
    wi("sha-384", "SHA-384", DIGEST, QS, "info"),
    wi("sha512", "SHA-512", DIGEST, QS, "info"),
    wi("sha-512", "SHA-512", DIGEST, QS, "info"),
    i("sha3_256", "SHA3-256", DIGEST, QS, "info"),
    i("sha3-256", "SHA3-256", DIGEST, QS, "info"),
    i("sha3_384", "SHA3-384", DIGEST, QS, "info"),
    i("sha3-384", "SHA3-384", DIGEST, QS, "info"),
    i("sha3_512", "SHA3-512", DIGEST, QS, "info"),
    i("sha3-512", "SHA3-512", DIGEST, QS, "info"),
    wi("shake128", "SHAKE128", DIGEST, QS, "info"),
    wi("shake256", "SHAKE256", DIGEST, QS, "info"),
    i("blake2b", "BLAKE2b", DIGEST, QS, "info"),
    i("blake2s", "BLAKE2s", DIGEST, QS, "info"),
    wi("blake3", "BLAKE3", DIGEST, QS, "info"),
    // HMAC, with the hash where the name gives it.
    w("HS256", "HMAC-SHA256", MAC, QS, "info"),
    w("HS384", "HMAC-SHA384", MAC, QS, "info"),
    w("HS512", "HMAC-SHA512", MAC, QS, "info"),
    i("hmacsha256", "HMAC-SHA256", MAC, QS, "info"),
    i("hmac-sha256", "HMAC-SHA256", MAC, QS, "info"),
    i("hmac_sha256", "HMAC-SHA256", MAC, QS, "info"),
    i("hmacsha384", "HMAC-SHA384", MAC, QS, "info"),
    i("hmac-sha384", "HMAC-SHA384", MAC, QS, "info"),
    i("hmac_sha384", "HMAC-SHA384", MAC, QS, "info"),
    i("hmacsha512", "HMAC-SHA512", MAC, QS, "info"),
    i("hmac-sha512", "HMAC-SHA512", MAC, QS, "info"),
    i("hmac_sha512", "HMAC-SHA512", MAC, QS, "info"),
    i("hmac", "HMAC", MAC, QS, "info"),
    // Key derivation and password hashing.
    i("argon2", "Argon2", KDF, QS, "info"),
    wi("scrypt", "scrypt", KDF, QS, "info"),
    wi("bcrypt", "bcrypt", KDF, QS, "info"),
    i("pbkdf2", "PBKDF2", KDF, QS, "info"),
    wi("hkdf", "HKDF", KDF, QS, "info"),
    // Library context
    p("openssl/ssl.h", "TLS (OpenSSL)", ENC, CTX, "medium"),
    w("import ssl", "TLS (Python ssl)", ENC, CTX, "medium"),
    p("from cryptography", "pyca/cryptography", "library usage", CTX, "medium"),
    i("wolfssl", "wolfSSL", "library usage", CTX, "medium"),
    i("mbedtls", "Mbed TLS", "library usage", CTX, "medium"),
];

/// RSA or elliptic-curve, for merging matches of the same use on one line.
fn family(algorithm: &str) -> Option<&'static str> {
    if algorithm.starts_with("RSA/EC") {
        None
    } else if algorithm.starts_with("RSA") {
        Some("RSA")
    } else if algorithm.starts_with("EC") {
        Some("EC")
    } else {
        None
    }
}

/// A name with no key size, curve or JWT algorithm.
fn generic(algorithm: &str) -> bool {
    matches!(algorithm, "RSA" | "ECDSA" | "ECDH" | "ECDSA/ECDH" | "EC (ECDSA/ECDH)")
}

fn curve(algorithm: &str) -> Option<&'static str> {
    ["P-256", "P-384", "P-521"].into_iter().find(|c| algorithm.contains(c))
}

/// Whether `other`, matched on the same line, already reports the use that
/// `algorithm` reports, so `algorithm` would count it twice:
/// - plain ML-KEM beside a named hybrid;
/// - generic library key generation beside the specific RSA or EC algorithm;
/// - a name with no size beside the same family with one, as in
///   `ecdsa.GenerateKey(elliptic.P256(), ...)` (ECDSA and P-256);
/// - a curve beside the JWT algorithm that uses it, as in
///   `{"alg":"ES256","crv":"P-256"}` (ES256 and P-256).
pub fn supersedes(other: &str, algorithm: &str) -> bool {
    if other == algorithm {
        return false;
    }
    match algorithm {
        "ML-KEM" => other.contains("hybrid"),
        // AES-256-GCM and AESGCM on one line, HMAC-SHA256 and SHA-256 or HMAC.
        "AES" => other.starts_with("AES-"),
        "HMAC" => other.starts_with("HMAC-"),
        _ if algorithm.starts_with("SHA-") && !algorithm.starts_with("SHA-1") => other == format!("HMAC-SHA{}", &algorithm[4..]),
        "RSA/EC (library keygen)" => other.starts_with("RSA") || other.starts_with("ECDSA"),
        _ if generic(algorithm) => family(algorithm).is_some() && family(other) == family(algorithm) && !generic(other),
        _ if family(algorithm) == Some("EC") && !algorithm.contains("JWT") => {
            curve(algorithm).is_some() && other.contains("JWT") && curve(other) == curve(algorithm)
        }
        _ => false,
    }
}

// File extensions scanned as source (spec 4.1 source-code collector).
pub const SOURCE_EXTS: &[&str] = &[
    "c", "h", "cpp", "hpp", "cc", "hh", "rs", "go", "py", "js", "jsx", "mjs",
    "cjs", "ts", "tsx", "java", "cs", "rb", "php", "swift", "kt", "scala", "m",
    "mm", "sh", "yaml", "yml", "toml", "json", "cfg", "conf", "cnf", "ini", "tf",
    "gradle", "cmake", "txt", "md", "rst", "xml", "properties", "env",
];

/// Files without a useful extension that are scanned as source.
pub const SOURCE_NAMES: &[&str] = &["sshd_config", "ssh_config", "Dockerfile"];

/// Dependency lock files: their hashes check downloads, so quantum-safe
/// patterns (sha512 in an npm integrity value) are not looked for there.
pub const LOCK_FILES: &[&str] = &[
    "package-lock.json", "npm-shrinkwrap.json", "yarn.lock", "pnpm-lock.yaml", "composer.lock", "Gemfile.lock",
    "Cargo.lock", "poetry.lock", "Pipfile.lock", "packages.lock.json", "bun.lock", "go.sum",
];

/// How comments are written in a file, so matches inside them are reported
/// at low confidence. Documentation is low confidence throughout.
#[derive(Clone, Copy, PartialEq)]
pub enum Comments {
    Hash,
    Slash,
    Document,
    /// XML: <!-- ... -->, which can span lines (see `XmlComments`).
    Xml,
    Unknown,
}

pub fn comment_style(ext: &str, name: &str) -> Comments {
    match ext {
        "py" | "rb" | "sh" | "yaml" | "yml" | "toml" | "cfg" | "conf" | "cnf" | "ini" | "tf"
        | "properties" | "env" | "cmake" => Comments::Hash,
        "c" | "h" | "cpp" | "hpp" | "cc" | "hh" | "rs" | "go" | "js" | "jsx" | "mjs" | "cjs"
        | "ts" | "tsx" | "java" | "cs" | "php" | "swift" | "kt" | "scala" | "m" | "mm"
        | "gradle" => Comments::Slash,
        "md" | "rst" | "txt" => Comments::Document,
        "xml" => Comments::Xml,
        _ if SOURCE_NAMES.contains(&name) => Comments::Hash,
        _ => Comments::Unknown,
    }
}

/// Byte offset where a comment starts on this line, if any. Approximate: a
/// marker inside a string literal is also taken as a comment.
pub fn comment_start(line: &str, style: Comments) -> Option<usize> {
    let trimmed = line.trim_start();
    let indent = line.len() - trimmed.len();
    match style {
        Comments::Document => Some(0),
        Comments::Hash => line.find('#'),
        Comments::Slash => {
            if trimmed.starts_with("/*") || trimmed.starts_with('*') {
                return Some(indent);
            }
            // "//" not preceded by ':' (to skip URLs such as https://).
            line.match_indices("//").map(|(i, _)| i).find(|&i| i == 0 || line.as_bytes()[i - 1] != b':')
        }
        Comments::Xml => line.find("<!--"),
        Comments::Unknown => None,
    }
}

/// Commands whose text inside a string is a real use, not a message:
/// "openssl genrsa -out key.pem 2048" runs key generation.
const COMMANDS: &[&str] = &["openssl", "ssh-keygen", "ssh", "keytool", "certutil", "gpg", "step", "cfssl", "certbot"];

/// Everyday English words: text with one of them is written for a person.
const PROSE_WORDS: &[&str] = &[
    "a", "an", "the", "is", "are", "was", "were", "be", "been", "not", "to", "of", "for", "with", "from", "by",
    "on", "in", "at", "as", "when", "but", "and", "or", "should", "must", "can", "cannot", "could", "would", "will",
    "only", "has", "have", "does", "do", "did", "if", "than", "then", "this", "that", "these", "those", "it", "its",
    "you", "your", "we", "our", "please", "try", "unable", "invalid", "failed", "expects", "expected", "unexpected",
    "required", "requires", "supported", "unsupported", "given", "provided",
];

/// Calls whose string argument is a message: output, logging, errors and test titles.
const MESSAGE_CALLS: &[&str] = &[
    "print", "println", "printf", "eprintln", "write", "writeline", "log", "info", "debug", "warn", "warning",
    "fatal", "fatalf", "panic", "panicf", "trace", "deb", "assert", "expect", "it", "describe", "context", "test",
];

/// Whether string text reads as a sentence: a space, at least three words of
/// letters, no command-line option (" -out", " --curve"), not a command
/// ("openssl genrsa ...") and no key data (SSH key data, which starts with
/// AAAA as in "ssh-rsa AAAAB3NzaC1yc2E...", or any run of 60 characters).
fn sentence_like(text: &str) -> bool {
    let t = text.trim();
    if !t.contains(' ') {
        return false;
    }
    let first = t.split_whitespace().next().unwrap_or("").to_ascii_lowercase();
    if COMMANDS.contains(&first.as_str()) {
        return false;
    }
    let b = t.as_bytes();
    let option = (1..b.len()).any(|i| {
        b[i - 1].is_ascii_whitespace() && b[i] == b'-' && b.get(i + 1).map_or(false, |&c| c.is_ascii_alphabetic() || c == b'-')
    });
    let blob = t
        .split(|c: char| !(c.is_ascii_alphanumeric() || c == '+' || c == '/' || c == '='))
        .any(|w| (w.starts_with("AAAA") && w.len() >= 12) || w.len() >= 60);
    if option || blob {
        return false;
    }
    t.split(|c: char| !c.is_ascii_alphabetic()).filter(|w| w.len() >= 2).count() >= 3
}

fn has_prose_word(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphabetic())
        .any(|w| PROSE_WORDS.contains(&w.to_ascii_lowercase().as_str()))
}

/// Whether the code just before a string passes it to an output, logging,
/// error or test-title call: Console.WriteLine($"...", throw new XException("...",
/// t.Errorf("...", it('...'.
fn message_call(before: &str) -> bool {
    let t = before.trim_end().trim_end_matches(|c: char| matches!(c, '$' | '@' | 'f' | 'F' | 'r' | 'R' | 'b' | 'B'));
    let Some(t) = t.trim_end().strip_suffix('(') else {
        return false;
    };
    let name: String = t
        .trim_end()
        .chars()
        .rev()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_' || *c == '.' || *c == ':' || *c == '<' || *c == '>')
        .collect::<Vec<_>>()
        .into_iter()
        .rev()
        .collect();
    let lower = name.to_ascii_lowercase();
    let last = lower.rsplit(|c| c == '.' || c == ':').next().unwrap_or("");
    MESSAGE_CALLS.contains(&last) || lower.contains("error") || lower.contains("exception") || lower.ends_with("err")
}

/// Whether string text is a message to a person ("[RSA-2048 DISPATCH]
/// Verified" printed to the console, "must be one of: RS256, PS256") rather
/// than a setting ("ML-KEM-768", "SHA256withRSA"), a command, configuration
/// ("HostCertificate /etc/ssh/ssh_host_rsa_key-cert.pub", "DEK-Info: RC4")
/// or key data.
pub fn is_message(text: &str, before: &str) -> bool {
    sentence_like(text) && (has_prose_word(text) || message_call(before))
}

/// Byte ranges of the line, before `end`, that are message text inside a
/// string literal. Interpolation holes such as {MLKem.IsSupported} are code
/// and are never part of a range.
pub fn message_spans(line: &str, end: usize) -> Vec<(usize, usize)> {
    let b = &line.as_bytes()[..end.min(line.len())];
    let mut spans = Vec::new();
    let mut i = 0;
    while i < b.len() {
        let q = b[i];
        if q != b'"' && q != b'\'' && q != b'`' {
            i += 1;
            continue;
        }
        // Inside a string: collect its text parts, skipping {holes}.
        let mut parts: Vec<(usize, usize)> = Vec::new();
        let mut start = i + 1;
        let mut j = i + 1;
        let mut closed = false;
        while j < b.len() {
            match b[j] {
                b'\\' => j += 2,
                c if c == q => {
                    closed = true;
                    break;
                }
                b'{' if b.get(j + 1) != Some(&b'{') => {
                    parts.push((start, j));
                    let mut depth = 0;
                    while j < b.len() {
                        if b[j] == b'{' {
                            depth += 1;
                        } else if b[j] == b'}' {
                            depth -= 1;
                            if depth == 0 {
                                break;
                            }
                        }
                        j += 1;
                    }
                    j += 1;
                    start = j;
                }
                _ => j += 1,
            }
        }
        let stop = j.min(b.len());
        if start < stop {
            parts.push((start, stop));
        }
        let text: String = parts.iter().map(|&(s, e)| String::from_utf8_lossy(&b[s..e]).into_owned()).collect::<Vec<_>>().join(" ");
        if is_message(&text, std::str::from_utf8(&b[..i]).unwrap_or("")) {
            spans.extend(parts);
        }
        i = if closed { j + 1 } else { b.len() };
    }
    spans
}

/// Whether the match at `at` (length `len`) is only part of the name of a
/// test being declared, such as func TestEd25519Verify( or
/// def test_ed25519_load(: an identifier longer than the match, with "test"
/// as one of its words, right after a declaration keyword.
/// "latestRsaKey" is not a test name: "test" must be a whole word part.
pub fn in_test_name(line: &str, at: usize, len: usize) -> bool {
    let b = line.as_bytes();
    let ident = |c: u8| c.is_ascii_alphanumeric() || c == b'_';
    let mut s = at;
    while s > 0 && ident(b[s - 1]) {
        s -= 1;
    }
    let mut e = (at + len).min(b.len());
    while e < b.len() && ident(b[e]) {
        e += 1;
    }
    if e - s <= len {
        return false;
    }
    // Only where the name is declared: def / func / fn / function / class /
    // sub, or a method signature such as "public void TestRsa(" or
    // "func (s *Suite) TestRsa(". A name used elsewhere (a file name, a
    // variable) is left counted.
    let before = line[..s].trim_end();
    let keyword = before.rsplit(|c: char| c.is_whitespace() || c == ')').next().unwrap_or("");
    let go_method = before.ends_with(')') && before.trim_start().starts_with("func ");
    let declared = go_method
        || matches!(keyword, "def" | "func" | "fn" | "function" | "class" | "sub")
        || (line[e..].trim_start().starts_with('(')
            && ["void ", "public ", "private ", "protected ", "async ", "static "].iter().any(|k| before.contains(k)));
    if !declared {
        return false;
    }
    // Words of the identifier: split on _ and where a capital follows a
    // lower-case letter or a digit (camelCase).
    let mut words: Vec<String> = Vec::new();
    let mut word = String::new();
    for i in s..e {
        let c = b[i];
        let boundary = c == b'_' || (c.is_ascii_uppercase() && i > s && (b[i - 1].is_ascii_lowercase() || b[i - 1].is_ascii_digit()));
        if boundary && !word.is_empty() {
            words.push(std::mem::take(&mut word));
        }
        if c != b'_' {
            word.push(c.to_ascii_lowercase() as char);
        }
    }
    if !word.is_empty() {
        words.push(word);
    }
    words.iter().any(|w| w == "test" || w == "tests" || w == "testdata")
}

/// XML comments that run over several lines: lines inside one are comment
/// from the start.
#[derive(Default)]
pub struct XmlComments {
    open: bool,
}

impl XmlComments {
    /// Where the comment starts on this line, if the line has one.
    pub fn line(&mut self, line: &str) -> Option<usize> {
        if self.open {
            self.open = !line.contains("-->");
            return Some(0);
        }
        let start = line.find("<!--")?;
        self.open = !line[start..].contains("-->");
        Some(start)
    }
}

/// Python docstrings: a triple-quoted string that starts a statement (a bare
/// string, such as the first line of a module, class or function) is
/// documentation. A triple-quoted string assigned or passed as data, such as
/// HOSTS = """...""", or on its own line after an open call, is not.
#[derive(Default)]
pub struct Docstrings {
    /// The open triple quote, and whether it began a docstring.
    open: Option<(&'static str, bool)>,
    /// The previous code line continues a statement: ends in ( [ { , = + or \.
    continues: bool,
}

impl Docstrings {
    /// Whether this line is (part of) a docstring. Call once per line, in order.
    pub fn line(&mut self, line: &str) -> bool {
        if let Some((q, doc)) = self.open {
            if let Some(end) = line.find(q) {
                self.open = None;
                self.continues = Self::continues_after(&line[end + 3..]);
            }
            return doc;
        }
        let first = [r#"""""#, "'''"].into_iter().filter_map(|q| line.find(q).map(|i| (i, q))).min();
        let Some((at, q)) = first else {
            let code = line.split('#').next().unwrap_or("");
            if !code.trim().is_empty() {
                self.continues = Self::continues_after(code);
            }
            return false;
        };
        let start = line.len() - line.trim_start().len();
        let prefix = &line[start..at];
        let bare = prefix.len() <= 2 && prefix.chars().all(|c| "rRuUbBfF".contains(c));
        let doc = bare && !self.continues;
        let rest = &line[at + 3..];
        match rest.find(q) {
            Some(end) => self.continues = Self::continues_after(&rest[end + 3..]),
            None => self.open = Some((q, doc)),
        }
        doc
    }

    fn continues_after(code: &str) -> bool {
        let t = code.split('#').next().unwrap_or("").trim_end();
        t.ends_with(['(', '[', '{', ',', '=', '+', '\\'])
    }
}

fn is_word_byte(b: u8) -> bool {
    b.is_ascii_alphanumeric() || b == b'_'
}

/// Byte offsets where the pattern matches this line. `lower` is the line in
/// ASCII lower case, which keeps byte offsets the same as `line`.
pub fn matches(p: &Pattern, line: &str, lower: &str) -> Vec<usize> {
    let hay = if p.any_case { lower } else { line };
    let bytes = hay.as_bytes();
    let needle = p.needle.as_bytes();
    let check_left = p.word && needle.first().map_or(false, |&b| is_word_byte(b));
    let check_right = p.word && needle.last().map_or(false, |&b| is_word_byte(b));
    hay.match_indices(p.needle)
        .map(|(at, _)| at)
        .filter(|&at| !(check_left && at > 0 && is_word_byte(bytes[at - 1])))
        .filter(|&at| p.not_after.is_empty() || !hay[..at].ends_with(p.not_after))
        .filter(|&at| {
            let end = at + needle.len();
            !(check_right && end < bytes.len() && is_word_byte(bytes[end]))
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn hits(needle_alg: &str, line: &str) -> bool {
        let lower = line.to_ascii_lowercase();
        PATTERNS.iter().any(|p| p.algorithm == needle_alg && !matches(p, line, &lower).is_empty())
    }

    #[test]
    fn desktop_additions() {
        assert!(hits("SecP384r1MLKEM1024 hybrid", "-groups SecP384r1MLKEM1024:MLKEM1024"));
        assert!(hits("SecP256r1MLKEM768 hybrid", "curves = [\"SecP256r1MLKEM768\"]"));
        assert!(hits("X25519MLKEM768 hybrid", "groups: X25519Kyber768, X25519"));
        assert!(hits("MD5", "Mac.getInstance(\"HmacMD5\")"));
    }

    #[test]
    fn any_case_needles_are_lower_case() {
        for p in PATTERNS.iter().filter(|p| p.any_case) {
            assert_eq!(p.needle, p.needle.to_ascii_lowercase(), "{}", p.needle);
        }
    }

    #[test]
    fn word_boundaries() {
        assert!(hits("MD5", "hashlib.md5(data)"));
        assert!(!hits("MD5", "checksum = md5sum_path"));
        assert!(hits("RC4", "from Crypto.Cipher import ARC4"));
        assert!(!hits("RC4", "ARC42 module"));
        assert!(hits("X25519", "ssl_ecdh_curve X25519MLKEM768:X25519;"));
        assert!(!hits("X25519", "ssl_ecdh_curve X25519MLKEM768;"));
        assert!(!hits("SHA-1", "commit_sha1 = head"));
        assert!(hits("ECDSA/ECDH P-521", "createECDH('secp521r1')"));
        assert!(!hits("DSA", "const dsaScore = 3;"));
    }

    #[test]
    fn dotnet() {
        assert!(hits("RSA", "using var rsa = new RSACryptoServiceProvider(2048);"));
        assert!(hits("RSA", "using var rsa = RSA.Create(3072);"));
        assert!(hits("ECDSA", "var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);"));
        assert!(hits("ECDSA/ECDH P-256", "var key = ECDsa.Create(ECCurve.NamedCurves.nistP256);"));
        assert!(hits("ECDH", "using var ecdh = ECDiffieHellman.Create();"));
        assert!(!hits("DH", "using var ecdh = ECDiffieHellman.Create();"));
        assert!(hits("DH", "const dh = crypto.createDiffieHellman(2048);"));
        assert!(hits("DH", "KeyPairGenerator.getInstance(\"DiffieHellman\");"));
        assert!(hits("DH", "public function testDiffieHellmanKeyAgreement(): void"));
        assert!(hits("DSA", "var dsa = new DSACryptoServiceProvider();"));
        assert!(!hits("DSA", "var key = ECDsa.Create();"));
        assert!(hits("3DES", "var des = new TripleDESCryptoServiceProvider();"));
        // Quantum-safe algorithms, and names they must not take from others.
        assert!(hits("AES-256", "cipher = createCipheriv('aes-256-gcm', key, iv)"));
        assert!(hits("AES-128", "EVP_EncryptInit_ex(ctx, EVP_aes_128_gcm(), NULL, key, iv);"));
        assert!(hits("AES", "aesgcm = AESGCM(key)"));
        assert!(hits("SHA-256", "digest = hashlib.sha256(data).hexdigest()"));
        assert!(!hits("SHA-256", "Signature.getInstance(\"SHA256withRSA\");"));
        assert!(!hits("SHA-256", "sha256sum target/release/qsearch"));
        assert!(hits("HMAC-SHA256", "Mac mac = Mac.getInstance(\"HmacSHA256\");"));
        assert!(hits("HMAC-SHA256", "jwt.sign(payload, secret, { algorithm: 'HS256' })"));
        assert!(hits("bcrypt", "hashed = bcrypt.hashpw(password, bcrypt.gensalt())"));
        assert!(supersedes("AES-256", "AES"));
        // XML comments, over one line or several.
        let mut x = XmlComments::default();
        assert_eq!(x.line("<!-- Used only for PS256 -->"), Some(0));
        assert_eq!(x.line("<dependency>RSA</dependency>"), None);
        assert_eq!(x.line("  <!-- RSA"), Some(2));
        assert_eq!(x.line("  still RSA -->"), Some(0));
        assert_eq!(x.line("<alg>RSA</alg>"), None);
        assert!(supersedes("HMAC-SHA256", "SHA-256"));
        assert!(supersedes("HMAC-SHA256", "HMAC"));
        assert!(!supersedes("HMAC-SHA256", "SHA-1"));
        assert!(!hits("DES", "var des = new TripleDESCryptoServiceProvider();"));
        assert!(!hits("DES", "var des = TripleDES.Create();"));
        assert!(hits("DES", "var des = DES.Create();"));
        assert!(hits("MD5", "var md5 = new MD5CryptoServiceProvider();"));
        assert!(hits("MD5", "var md5 = MD5.Create();"));
        assert!(hits("SHA-1", "var sha = new SHA1Managed();"));
        assert!(hits("SHA-1", "var sha = SHA1.Create();"));
        assert!(hits("RC2", "var rc2 = new RC2CryptoServiceProvider();"));
    }

    fn in_message(line: &str, needle: &str) -> bool {
        let at = line.find(needle).unwrap();
        message_spans(line, line.len()).iter().any(|&(s, e)| at >= s && at < e)
    }

    #[test]
    fn messages_are_not_settings() {
        assert!(in_message("Console.WriteLine($\"[RSA-2048 DISPATCH] Verified={x.Topic} | Alg={a}\");", "RSA-2048"));
        assert!(in_message("Remediation: \"Migrate key establishment to ML-KEM-768/1024 (FIPS 203).\"));", "ML-KEM"));
        assert!(in_message("}).to.throw('\"alg\" parameter for \"rsa\" key type must be one of: RS256, PS256.');", "RS256"));
        assert!(in_message("describe('signing with pub key as HS256 and whitelisting only RS256', function () {", "RS256"));
        assert!(!in_message("Console.WriteLine($\"Native ML-KEM Supported: {MLKem.IsSupported}\");", "MLKem"));
        assert!(!in_message("kemAlgorithm: \"ML-KEM-768\",", "ML-KEM"));
        assert!(!in_message("Signature.getInstance(\"SHA256withRSA\");", "RSA"));
        assert!(!in_message("Cipher.getInstance(\"RSA/ECB/OAEPWithSHA-256AndMGF1Padding\");", "RSA"));
        assert!(!in_message("jwt.verify(token, key, { algorithms: ['RS256', 'PS256'] });", "RS256"));
        assert!(!in_message("subprocess.run(\"openssl genrsa -out key.pem 2048\", shell=True)", "genrsa"));
        assert!(!in_message("run(\"ssh-keygen -t ecdsa -b 256 -f id\")", "ecdsa"));
        assert!(!in_message("os.system('openssl ecparam -name prime256v1 -genkey')", "prime256v1"));
        assert!(!in_message("var rsa = RSA.Create(2048); // \"some text here now\"", "RSA.Create"));
        assert!(!in_message("RUN echo 'HostCertificate /etc/ssh/ssh_host_rsa_key-cert.pub' >> /etc/ssh/sshd_config", "rsa"));
        assert!(!in_message("\"DEK-Info: DES-EDE3-CBC\",", "DES-EDE3"));
        assert!(!in_message("PUB_RSA = \"ssh-rsa AAAAB3NzaC1yc2EAAAABIwAAAIEA049W6geFpmsljTwfvI1UmKWWJPNFI74 user@host\"", "ssh-rsa"));
        assert!(!in_message("echo 'KexAlgorithms +diffie-hellman-group-exchange-sha256,diffie-hellman-group14-sha1' >> sshd_config", "sha1"));
        assert!(in_message("return newError(\"RSA-PSS verify expects *rsa.PublicKey\", ErrInvalidKeyType)", "RSA-PSS"));
        assert!(in_message("Console.WriteLine($\"[ECC P-256 DISPATCH] Verified={u.Topic} | Alg={e.KeyExchangeAlgorithm}\");", "P-256"));
        assert!(in_message("Console.WriteLine($\"Using RSA-2048 signing with token EXAMPLE-TOKEN for the API\");", "RSA-2048"));
        assert!(in_message("throw new UnsupportedCurveException('Only P-256, P-384, P-521 and secp256k1 curves are accepted');", "P-256"));
    }

    #[test]
    fn test_names() {
        let n = |line: &str, needle: &str| in_test_name(line, line.find(needle).unwrap(), needle.len());
        assert!(n("func TestEd25519Verify(t *testing.T) {", "Ed25519"));
        assert!(n("    def test_ed25519_load_from_file_obj(self):", "ed25519"));
        assert!(!n("\tfor _, data := range ed25519TestData {", "ed25519"));
        assert!(!n("        _support(\"test_ed25519_password.key\"), b\"abc123\"", "ed25519"));
        assert!(n("class TestMLKEM:", "MLKEM"));
        assert!(n("    public void TestRsaSigning()", "Rsa"));
        assert!(n("func (s *Suite) TestEd25519Sign(t *testing.T) {", "Ed25519"));
        assert!(n("    public function testBadRSEd25519(): void", "Ed25519"));
        assert!(!n("var latestRsaKey = RSA.Create(2048);", "RSA.Create"));
        assert!(!n("key := ed25519.NewKeyFromSeed(seed)", "ed25519"));
        assert!(!n("const ES256 = 'ES256';", "ES256"));
        assert!(!n("latestRsaKey", "Rsa"));
    }

    #[test]
    fn docstrings() {
        let mut d = Docstrings::default();
        let lines = [
            (r#""""ML-KEM hybrid key exchange for SSH."#, true),
            ("Combines ML-KEM-768 with X25519.", true),
            (r#"""""#, true),
            ("import os", false),
            (r#"HOSTS = """\"#, false),
            ("secure.example.com ssh-rsa AAAAB3Nza", false),
            (r#"""""#, false),
            ("def f(x):", false),
            (r#"    """Sign with RSA-PSS.""""#, true),
            ("    key = load(", false),
            (r#"        """ssh-ed25519 AAAAC3Nza""")"#, false),
            ("    r'''Raw docstring about ECDSA'''", true),
            ("    x = 1", false),
        ];
        for (line, want) in lines {
            assert_eq!(d.line(line), want, "{line}");
        }
    }

    #[test]
    fn one_finding_per_use() {
        assert!(supersedes("ECDSA/ECDH P-256", "ECDSA"));
        assert!(!supersedes("ECDSA", "ECDSA/ECDH P-256"));
        assert!(supersedes("ECDSA P-256 (JWT ES256)", "ECDSA/ECDH P-256"));
        assert!(!supersedes("ECDSA P-384 (JWT ES384)", "ECDSA/ECDH P-256"));
        assert!(supersedes("RSA (JWT RS256)", "RSA"));
        assert!(!supersedes("ECDSA/ECDH P-256", "RSA"));
        assert!(!supersedes("ECDSA", "ECDH"));
        assert!(!supersedes("RSA", "RSA"));
        assert!(supersedes("X25519MLKEM768 hybrid", "ML-KEM"));
        assert!(supersedes("SecP384r1MLKEM1024 hybrid", "ML-KEM"));
    }

    #[test]
    fn comments() {
        assert_eq!(comment_start("x = 1  # RSA", Comments::Hash), Some(7));
        assert_eq!(comment_start("url = 'https://a' // RSA", Comments::Slash), Some(18));
        assert_eq!(comment_start(" * RSA", Comments::Slash), Some(1));
        assert_eq!(comment_start("#include <openssl/ssl.h>", Comments::Slash), None);
    }
}
